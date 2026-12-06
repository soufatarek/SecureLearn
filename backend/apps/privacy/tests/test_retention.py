import datetime
from io import StringIO

import pytest
from django.core.management import CommandError, call_command
from django.utils import timezone

from apps.academics.models import CourseOffering, Enrolment, EnrolmentStatus, RoleInCourse, Term
from apps.accounts.models import User, UserStatus
from apps.audit.models import AuditLog, Outcome
from apps.privacy.models import DataSubjectRequest
from apps.privacy.services import RetentionAborted, _years_before, apply_retention, retention_candidates
from apps.privacy.tasks import retention_anonymise
from apps.rbac.models import ScopeType, UserRole
from apps.rbac.services import grant_role, revoke_grant

pytestmark = pytest.mark.django_db


def years_ago(years: float) -> datetime.date:
    return timezone.localdate() - datetime.timedelta(days=int(years * 365.25))


def old_offering(world, name: str, end: datetime.date) -> CourseOffering:
    term = Term.objects.create(name=name, start_date=end - datetime.timedelta(days=90), end_date=end)
    return CourseOffering.objects.create(course=world.course_cs, term=term, section="A")


def graduate(world, email: str, years: float = 7, *, end: datetime.date | None = None,
             status: str = EnrolmentStatus.COMPLETED) -> User:
    """A STUDENT whose only enrolment is in a term that ended ``years`` ago (or on ``end``)."""
    offering = old_offering(world, f"Term {email}", end or years_ago(years))
    user = User.objects.create_user(email=email, password=None, full_name="Grad Uate")
    grant_role(user=user, role_code="STUDENT", scope_type=ScopeType.UNIVERSITY, granted_by=world.registrar)
    Enrolment.objects.create(user=user, offering=offering, status=status)
    return user


def candidate_ids() -> set:
    return set(retention_candidates().values_list("pk", flat=True))


def test_graduate_older_than_six_years_is_anonymised_and_audited(world):
    old = graduate(world, "old@example.org", 7)
    assert apply_retention() == 1
    old.refresh_from_db()
    assert old.status == UserStatus.DELETED and old.full_name == "Deleted user"
    assert old.email.endswith("@invalid") and not old.has_usable_password()
    assert Enrolment.objects.filter(user=old, status=EnrolmentStatus.COMPLETED).count() == 1  # record kept
    entry = AuditLog.objects.get(action="privacy.retention.anonymise")
    assert entry.object_type == "user" and entry.object_id == str(old.pk) and entry.actor_id is None
    assert "old@example.org" not in str(entry.__dict__)  # no PII in the audit row
    # world users (active enrolments, staff) are untouched
    assert not User.objects.filter(status=UserStatus.DELETED).exclude(pk=old.pk).exists()


def test_graduate_five_years_ago_is_kept(world):
    graduate(world, "recent@example.org", 5)
    assert apply_retention() == 0


def test_boundary_day(world):
    cutoff = _years_before(timezone.localdate(), 6)
    on_cutoff = graduate(world, "edge@example.org", end=cutoff)
    day_before = graduate(world, "past@example.org", end=cutoff - datetime.timedelta(days=1))
    assert candidate_ids() == {day_before.pk} and on_cutoff.pk not in candidate_ids()


def test_feb_29():
    assert _years_before(datetime.date(2028, 2, 29), 6) == datetime.date(2022, 2, 28)
    assert _years_before(datetime.date(2028, 2, 29), 4) == datetime.date(2024, 2, 29)


def test_active_enrolment_is_kept(world):
    user = graduate(world, "returning@example.org", 7)
    Enrolment.objects.create(user=user, offering=world.offering_math)  # ACTIVE in the current term
    assert apply_retention() == 0


def test_withdrawn_only_is_kept(world):
    graduate(world, "withdrawn@example.org", 7, status=EnrolmentStatus.WITHDRAWN)
    assert apply_retention() == 0


def test_instructor_enrolment_is_kept(world):
    user = graduate(world, "taught@example.org", 10)
    Enrolment.objects.create(user=user, offering=old_offering(world, "Old taught", years_ago(9)),
                             role_in_course=RoleInCourse.INSTRUCTOR, status=EnrolmentStatus.COMPLETED)
    assert apply_retention() == 0


def test_staff_is_kept(world):
    user = graduate(world, "staff@example.org", 7)
    grant_role(user=user, role_code="AUDITOR", scope_type=ScopeType.UNIVERSITY, granted_by=world.sysadmin)
    assert apply_retention() == 0


def test_ex_staff_kept_until_grant_ended_before_window(world):
    user = graduate(world, "exstaff@example.org", 10)
    grant = grant_role(user=user, role_code="AUDITOR", scope_type=ScopeType.UNIVERSITY, granted_by=world.sysadmin)
    revoke_grant(grant, revoked_by=None)  # revoked today: still inside the retention window
    assert user.pk not in candidate_ids()
    ended = timezone.now() - datetime.timedelta(days=int(7 * 365.25))
    UserRole.objects.filter(pk=grant.pk).update(valid_from=ended - datetime.timedelta(days=30), valid_to=ended)
    assert user.pk in candidate_ids()


def test_current_coordinator_is_kept(world):
    user = graduate(world, "coord@example.org", 10)
    CourseOffering.objects.filter(pk=world.offering_math.pk).update(coordinator=user)
    assert apply_retention() == 0


def test_suspended_is_held(world):
    user = graduate(world, "held@example.org", 10)
    User.objects.filter(pk=user.pk).update(status=UserStatus.SUSPENDED)
    out = StringIO()
    call_command("apply_retention", stdout=out)
    assert "eligible=0 held=1" in out.getvalue()
    assert apply_retention() == 0


def test_open_dsr_is_kept(world):
    user = graduate(world, "dsr@example.org", 7)
    DataSubjectRequest.objects.create(user=user, type="ACCESS")
    assert apply_retention() == 0


def test_command_is_dry_run_by_default(world):
    user = graduate(world, "dry@example.org", 7)
    out = StringIO()
    call_command("apply_retention", stdout=out)
    text = out.getvalue()
    assert "years=6 cutoff=" in text and "now_utc=" in text and "cap=100" in text
    assert "eligible=1 held=0" in text
    user.refresh_from_db()
    assert user.status == UserStatus.ACTIVE and user.email == "dry@example.org"
    assert not AuditLog.objects.filter(action="privacy.retention.anonymise").exists()
    call_command("apply_retention", "--apply", stdout=out)
    user.refresh_from_db()
    assert user.status == UserStatus.DELETED


def test_idempotent_and_deleted_users_skipped(world):
    graduate(world, "twice@example.org", 7)
    assert retention_anonymise() == {"anonymised": 1}
    assert retention_candidates().count() == 0
    assert retention_anonymise() == {"anonymised": 0}
    assert AuditLog.objects.filter(action="privacy.retention.anonymise").count() == 1


@pytest.mark.parametrize("years", [0, 5])
def test_retention_floor(world, settings, years):
    settings.RETENTION_YEARS = years
    with pytest.raises(ValueError):
        apply_retention()
    with pytest.raises(ValueError):
        retention_candidates()


def assert_aborted_untouched(users):
    assert all(User.objects.get(pk=u.pk).status == UserStatus.ACTIVE for u in users)
    assert not AuditLog.objects.filter(action="privacy.retention.anonymise").exists()
    entry = AuditLog.objects.get(action="privacy.retention.aborted")
    assert entry.outcome == Outcome.ERROR


def test_cap_exceeded_aborts_without_changes(world):
    users = [graduate(world, "cap1@example.org", 7), graduate(world, "cap2@example.org", 8)]
    with pytest.raises(CommandError):
        call_command("apply_retention", "--apply", "--max", "1", stdout=StringIO())
    assert_aborted_untouched(users)


def test_cap_setting_aborts(world, settings):
    settings.RETENTION_MAX_PER_RUN = 1
    users = [graduate(world, "set1@example.org", 7), graduate(world, "set2@example.org", 8)]
    with pytest.raises(RetentionAborted):
        apply_retention()
    assert_aborted_untouched(users)


def test_no_recent_term_aborts(world):
    Term.objects.filter(pk=world.term.pk).update(start_date=years_ago(3) - datetime.timedelta(days=90),
                                                 end_date=years_ago(3))
    users = [graduate(world, "clock@example.org", 7)]
    with pytest.raises(RetentionAborted):
        apply_retention()
    assert_aborted_untouched(users)


def test_anonymisation_strips_session_fingerprints_and_retention_prunes_refresh_tokens(world):
    from apps.accounts.models import RefreshToken, UserSession
    from apps.accounts.services.sessions import issue_tokens

    old = graduate(world, "fp@example.org", 7)
    dead = UserSession.objects.create(user=old, session_key_hash="d" * 64, device_hash="h" * 64, ua_family="chrome/windows",
                                      ip="203.0.113.5", expires_at=timezone.now() - datetime.timedelta(days=3))
    issue_tokens(dead, generation=0)
    live_user = world.student
    live = UserSession.objects.create(user=live_user, session_key_hash="e" * 64,
                                      expires_at=timezone.now() + datetime.timedelta(hours=1))
    issue_tokens(live, generation=0)
    assert apply_retention() == 1
    dead.refresh_from_db()
    assert dead.ip is None and dead.ua_family == "" and dead.device_hash == ""
    assert not RefreshToken.objects.filter(session=dead).exists()  # expired family pruned
    assert RefreshToken.objects.filter(session=live).exists()  # live family untouched
