import datetime

import pytest
from django.core import mail
from django.utils import timezone

from apps.accounts.models import PasswordReset, User, UserProfile, UserSession
from apps.audit.models import AuditLog, Outcome
from apps.rbac.models import UserRole

pytestmark = pytest.mark.django_db

USERS = "/api/v1/admin/users/"
SYSTEM = "/api/v1/admin/system/"


# --------------------------------------------------------------------------- access control
def test_anonymous_gets_401(api_client, world):
    for path in (USERS, f"{USERS}lookup/?q=demo", SYSTEM, f"{USERS}{world.student.pk}/"):
        assert api_client.get(path).status_code == 401


@pytest.mark.parametrize("who", ["student", "instructor_cs", "hod_cs"])
def test_non_admins_cannot_list_or_create(client_for, world, who):
    client = client_for(getattr(world, who))
    assert client.get(USERS).status_code == 403
    assert client.post(USERS, {"email": "x@demo.securelearn.invalid", "full_name": "X"}).status_code == 403
    assert client.get(SYSTEM).status_code == 403
    assert client.patch(f"{USERS}{world.student.pk}/", {"status": "SUSPENDED"}).status_code == 403


def test_list_filters_and_fields(client_for, world):
    client = client_for(world.registrar)
    body = client.get(USERS, {"q": "Instructor"}).json()
    assert body["count"] == 2
    assert set(body["results"][0]) == {"id", "email", "full_name", "status", "mfa_enabled", "last_login_at",
                                       "created_at"}
    world.student_other.status = "SUSPENDED"
    world.student_other.save()
    rows = client.get(USERS, {"status": "SUSPENDED"}).json()["results"]
    assert [r["id"] for r in rows] == [str(world.student_other.pk)]
    assert client.get(USERS, {"status": "BOGUS"}).status_code == 400
    assert client.get(USERS, {"q": "x" * 101}).status_code == 400
    assert client.get(f"{USERS}{world.student.pk}/").status_code == 200
    assert client.get(f"{USERS}not-a-uuid/").status_code == 404


def test_auditor_reads_but_cannot_write(client_for, world):
    client = client_for(world.auditor)
    assert client.get(USERS).status_code == 200
    assert client.patch(f"{USERS}{world.student.pk}/", {"status": "SUSPENDED"}).status_code == 403
    assert client.post(USERS, {"email": "x@demo.securelearn.invalid", "full_name": "X"}).status_code == 403


def test_sql_metacharacters_in_search_are_inert(client_for, world):
    client = client_for(world.registrar)
    response = client.get(USERS, {"q": "' OR 1=1 --"})
    assert response.status_code == 200 and response.json()["count"] == 0


# --------------------------------------------------------------------------- lookup
def test_lookup_rules(client_for, world):
    client = client_for(world.hod_cs)
    assert client.get(f"{USERS}lookup/", {"q": "de"}).status_code == 400
    rows = client.get(f"{USERS}lookup/", {"q": "Instructor"}).json()
    assert {r["full_name"] for r in rows} == {"Demo Instructor CS", "Demo Instructor Maths"}
    assert set(rows[0]) == {"id", "full_name", "email"}
    world.instructor_math.status = "SUSPENDED"
    world.instructor_math.save()
    rows = client.get(f"{USERS}lookup/", {"q": "Instructor"}).json()
    assert [r["full_name"] for r in rows] == ["Demo Instructor CS"]
    assert client_for(world.student).get(f"{USERS}lookup/", {"q": "Instructor"}).status_code == 403


def test_lookup_limited_to_20(client_for, world):
    for i in range(25):
        User.objects.create_user(email=f"bulk{i}@demo.securelearn.invalid", full_name=f"Bulk Person {i}")
    assert len(client_for(world.hod_cs).get(f"{USERS}lookup/", {"q": "Bulk"}).json()) == 20


# --------------------------------------------------------------------------- create
def test_registrar_creates_account_with_student_only(client_for, world, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        response = client_for(world.registrar).post(
            USERS, {"email": "New.Student@Demo.Securelearn.invalid", "full_name": "  New Student  "})
    assert response.status_code == 201, response.content
    user = User.objects.get(email="new.student@demo.securelearn.invalid")
    assert user.full_name == "New Student" and not user.has_usable_password()
    grants = list(UserRole.objects.filter(user=user).values_list("role__code", "scope_type", "granted_by"))
    assert grants == [("STUDENT", "UNIVERSITY", world.registrar.pk)]
    reset = PasswordReset.objects.get(user=user)
    assert reset.expires_at > timezone.now() and reset.used_at is None
    assert len(mail.outbox) == 1 and "#token=" in mail.outbox[0].body
    assert reset.token_hash not in mail.outbox[0].body  # only the hash is stored
    assert AuditLog.objects.filter(action="user.create", object_id=str(user.pk), actor=world.registrar).exists()
    assert "password" not in str(response.json()).lower()


def test_create_rejects_duplicates_and_bad_input(client_for, world):
    client = client_for(world.registrar)
    dup = client.post(USERS, {"email": world.student.email.upper(), "full_name": "Dup"})
    assert dup.status_code == 409 and dup.json()["error"]["code"] == "conflict"
    assert client.post(USERS, {"email": "not-an-email", "full_name": "X"}).status_code == 400
    assert client.post(USERS, {"email": "ok@demo.securelearn.invalid", "full_name": ""}).status_code == 400
    assert client.post(USERS, {"email": "ok@demo.securelearn.invalid"}).status_code == 400


def test_create_requires_csrf(csrf_client, world):
    from apps.core.testing import login

    login(csrf_client, world.registrar)
    response = csrf_client.post(USERS, {"email": "n@demo.securelearn.invalid", "full_name": "N"})
    assert response.status_code == 403


# --------------------------------------------------------------------------- status changes
def test_suspend_revokes_sessions_and_audits(client_for, world):
    client_for(world.student)  # creates a session row
    assert UserSession.objects.filter(user=world.student, revoked_at__isnull=True).exists()
    response = client_for(world.registrar).patch(f"{USERS}{world.student.pk}/", {"status": "SUSPENDED"})
    assert response.status_code == 200 and response.json()["status"] == "SUSPENDED"
    assert not UserSession.objects.filter(user=world.student, revoked_at__isnull=True).exists()
    assert AuditLog.objects.filter(action="user.status", object_id=str(world.student.pk)).exists()


def test_unlock_resets_counters(client_for, world):
    world.student.status = "LOCKED"
    world.student.failed_logins = 5
    world.student.locked_until = timezone.now() + datetime.timedelta(minutes=10)
    world.student.save()
    response = client_for(world.registrar).patch(f"{USERS}{world.student.pk}/", {"status": "ACTIVE"})
    assert response.status_code == 200
    world.student.refresh_from_db()
    assert world.student.status == "ACTIVE" and world.student.failed_logins == 0 and world.student.locked_until is None


def test_temporary_lockout_can_be_cleared_without_status_change(client_for, world):
    world.student.failed_logins = 5
    world.student.locked_until = timezone.now() + datetime.timedelta(minutes=10)
    world.student.save()
    assert client_for(world.registrar).patch(f"{USERS}{world.student.pk}/", {"status": "ACTIVE"}).status_code == 200
    world.student.refresh_from_db()
    assert world.student.locked_until is None
    assert AuditLog.objects.filter(action="user.unlock", object_id=str(world.student.pk)).exists()


def test_close_account_is_terminal(client_for, world):
    client = client_for(world.registrar)
    assert client.patch(f"{USERS}{world.student.pk}/", {"status": "DELETED"}).status_code == 200
    assert client.patch(f"{USERS}{world.student.pk}/", {"status": "ACTIVE"}).status_code == 409


def test_cannot_change_own_status(client_for, world):
    for actor in (world.sysadmin, world.registrar):
        response = client_for(actor).patch(f"{USERS}{actor.pk}/", {"status": "SUSPENDED"})
        assert response.status_code == 403
        actor.refresh_from_db()
        assert actor.status == "ACTIVE"


def test_registrar_cannot_manage_privileged_accounts(client_for, world):
    client = client_for(world.registrar)
    for victim in (world.sysadmin, world.auditor, world.hod_cs):
        assert client.patch(f"{USERS}{victim.pk}/", {"status": "SUSPENDED"}).status_code == 403
        assert client.patch(f"{USERS}{victim.pk}/", {"full_name": "Hacked"}).status_code == 403
    world.sysadmin.refresh_from_db()
    assert world.sysadmin.status == "ACTIVE"


def test_sysadmin_can_suspend_registrar_and_rename(client_for, world):
    client = client_for(world.sysadmin)
    assert client.patch(f"{USERS}{world.registrar.pk}/", {"full_name": "Renamed"}).status_code == 200
    assert client.patch(f"{USERS}{world.registrar.pk}/", {"status": "SUSPENDED"}).status_code == 200


def test_update_validation(client_for, world):
    client = client_for(world.registrar)
    assert client.patch(f"{USERS}{world.student.pk}/", {}).status_code == 400
    assert client.patch(f"{USERS}{world.student.pk}/", {"status": "WHATEVER"}).status_code == 400
    # email and password are not writable
    client.patch(f"{USERS}{world.student.pk}/", {"full_name": "Ok", "email": "evil@x.invalid", "password": "x"})
    world.student.refresh_from_db()
    assert world.student.email == "student@demo.securelearn.invalid"


def test_suspended_actor_loses_access(client_for, world):
    client = client_for(world.registrar)
    world.registrar.status = "SUSPENDED"
    world.registrar.save()
    assert client.get(USERS).status_code in (401, 403)


# --------------------------------------------------------------------------- sensitive profile
@pytest.fixture
def profile(world):
    return UserProfile.objects.create(user=world.student, national_id="AB123456C", phone="07000000000",
                                      date_of_birth=datetime.date(2000, 1, 2), address="1 Test Street")


def test_profile_read_is_audited(client_for, world, profile):
    response = client_for(world.registrar).get(f"{USERS}{world.student.pk}/profile/")
    assert response.status_code == 200
    assert response.json()["national_id"] == "AB123456C" and response.json()["date_of_birth"] == "2000-01-02"
    assert AuditLog.objects.filter(action="profile.view_sensitive", actor=world.registrar,
                                   object_id=str(world.student.pk), outcome=Outcome.SUCCESS).count() == 1
    client_for(world.registrar).get(f"{USERS}{world.student.pk}/profile/")
    assert AuditLog.objects.filter(action="profile.view_sensitive").count() == 2


@pytest.mark.parametrize("who", ["sysadmin", "auditor", "hod_cs", "student_other", "instructor_cs"])
def test_profile_denied_for_everyone_but_registrar(client_for, world, profile, who):
    client = client_for(getattr(world, who))
    assert client.get(f"{USERS}{world.student.pk}/profile/").status_code == 403
    assert client.patch(f"{USERS}{world.student.pk}/profile/", {"phone": "1"}).status_code == 403
    assert not AuditLog.objects.filter(action="profile.view_sensitive", outcome=Outcome.SUCCESS).exists()


def test_profile_update_and_create(client_for, world, profile):
    client = client_for(world.registrar)
    assert client.patch(f"{USERS}{world.student.pk}/profile/", {"phone": "07111111111"}).status_code == 200
    profile.refresh_from_db()
    assert profile.phone == "07111111111" and profile.national_id == "AB123456C"
    assert AuditLog.objects.filter(action="profile.update", object_id=str(world.student.pk)).exists()
    bad = client.patch(f"{USERS}{world.student.pk}/profile/", {"date_of_birth": "2999-01-01"})
    assert bad.status_code == 400
    # no profile yet: all fields required to create one
    url = f"{USERS}{world.student_other.pk}/profile/"
    assert client.get(url).status_code == 404
    assert client.patch(url, {"phone": "1"}).status_code == 400
    full = {"national_id": "ZZ", "phone": "2", "date_of_birth": "1999-05-05", "address": "A"}
    assert client.patch(url, full).status_code == 200
    assert UserProfile.objects.get(user=world.student_other).national_id == "ZZ"


def test_profile_not_in_user_payloads(client_for, world, profile):
    text = client_for(world.registrar).get(f"{USERS}{world.student.pk}/").content.decode()
    assert "AB123456C" not in text and "national_id" not in text


# --------------------------------------------------------------------------- system settings
def test_system_settings_are_non_secret(client_for, world):
    response = client_for(world.sysadmin).get(SYSTEM)
    assert response.status_code == 200
    data = response.json()
    assert data["debug"] is False and data["database_vendor"] in ("sqlite", "postgresql")
    assert data["encryption_active_key_id"] == "test1"
    assert isinstance(data["unapplied_migrations"], int)
    text = response.content.decode()
    assert "dGVzdC1rZXk" not in text and "SECRET" not in text.upper().replace("TURNSTILE", "")
    assert AuditLog.objects.filter(action="system.view_settings", actor=world.sysadmin).exists()


def test_system_settings_forbidden_for_others_and_needs_mfa(client_for, world, settings):
    for who in (world.registrar, world.auditor, world.hod_cs, world.student):
        assert client_for(who).get(SYSTEM).status_code == 403
    settings.MFA_REQUIRED_FOR_STAFF = True
    response = client_for(world.sysadmin).get(SYSTEM)
    assert response.status_code == 403 and response.json()["error"]["code"] == "mfa_required"
    world.sysadmin.mfa_enabled = True
    world.sysadmin.save()
    assert client_for(world.sysadmin).get(SYSTEM).status_code == 200
