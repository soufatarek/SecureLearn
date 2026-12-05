import uuid

import pytest
from django.urls import reverse

from apps.academics.models import Enrolment
from apps.accounts.models import Consent, User, UserProfile, UserSession, UserStatus
from apps.audit.models import AuditLog
from apps.privacy.models import DataSubjectRequest

pytestmark = pytest.mark.django_db


def test_notice_is_public(api_client):
    res = api_client.get(reverse("privacy:notice"))
    assert res.status_code == 200 and "retention" in res.data


def test_self_endpoints_require_login(api_client):
    for name in ("consents", "dsr", "export"):
        assert api_client.get(reverse(f"privacy:{name}")).status_code == 401


def test_consent_grant_and_withdraw(world, client_for):
    client = client_for(world.student)
    assert client.post(reverse("privacy:consents"), {"purpose": "ANALYTICS"}).status_code == 201
    assert client.post(reverse("privacy:consents"), {"purpose": "ANALYTICS"}).status_code == 409
    assert client.post(reverse("privacy:consents"), {"purpose": "BOGUS"}).status_code == 400
    res = client.post(reverse("privacy:consent-withdraw", args=["ANALYTICS"]))
    assert res.status_code == 200 and res.data["withdrawn_at"]
    assert client.post(reverse("privacy:consent-withdraw", args=["ANALYTICS"])).status_code == 404
    assert client.post(reverse("privacy:consents"), {"purpose": "ANALYTICS"}).status_code == 201  # re-grant
    assert AuditLog.objects.filter(action__in=["consent.grant", "consent.withdraw"]).count() == 3
    # another user only ever sees their own rows
    assert client_for(world.student_other).get(reverse("privacy:consents")).data["results"] == []


def test_dsr_create_limit_and_ownership(world, client_for):
    client = client_for(world.student)
    assert client.post(reverse("privacy:dsr"), {"type": "ACCESS", "details": "please",
                                                "user": str(world.student_other.pk)}).status_code == 400  # D31
    for _ in range(3):
        res = client.post(reverse("privacy:dsr"), {"type": "ACCESS", "details": "please"})
        assert res.status_code == 201
    assert client.post(reverse("privacy:dsr"), {"type": "ACCESS"}).status_code == 409
    assert client.post(reverse("privacy:dsr"), {"type": "NOPE"}).status_code == 400
    assert DataSubjectRequest.objects.filter(user=world.student).count() == 3
    assert not DataSubjectRequest.objects.filter(user=world.student_other).exists()
    assert len(client_for(world.student_other).get(reverse("privacy:dsr")).data["results"]) == 0


def test_dsr_manage_permissions(world, client_for):
    dsr = DataSubjectRequest.objects.create(user=world.student, type="ACCESS")
    assert client_for(world.student).get(reverse("privacy:dsr-manage")).status_code == 403
    assert client_for(world.instructor_cs).get(reverse("privacy:dsr-manage")).status_code == 403
    assert client_for(world.auditor).get(reverse("privacy:dsr-manage")).data["count"] == 1
    # auditor may view but not process
    res = client_for(world.auditor).post(reverse("privacy:dsr-process", args=[dsr.pk]), {"status": "COMPLETED"})
    assert res.status_code == 403


def test_dsr_erasure_flow_anonymises_but_keeps_academic_records(world, client_for):
    UserProfile.objects.create(user=world.student, national_id="29801011234567", phone="0100",
                               date_of_birth="2000-01-01", address="x")
    student_client = client_for(world.student)  # a live session that erasure must kill
    student_client.post(reverse("privacy:consents"), {"purpose": "RESEARCH"})
    created = student_client.post(reverse("privacy:dsr"), {"type": "ERASURE", "details": "bye"})
    registrar = client_for(world.registrar)
    url = reverse("privacy:dsr-process", args=[created.data["id"]])
    assert registrar.post(url, {"status": "IN_PROGRESS", "note": "checking"}).data["status"] == "IN_PROGRESS"
    assert DataSubjectRequest.objects.get(pk=created.data["id"]).handler_note == "checking"  # note stored
    world.student.refresh_from_db()
    assert world.student.status == UserStatus.ACTIVE  # not instant
    res = registrar.post(url, {"status": "COMPLETED"})
    assert res.status_code == 200 and str(res.data["handled_by"]) == str(world.registrar.pk)
    user = User.objects.get(pk=world.student.pk)
    assert user.status == UserStatus.DELETED and user.full_name == "Deleted user"
    assert user.email.startswith("deleted+") and user.email.endswith("@invalid")
    assert not user.has_usable_password()
    assert not UserProfile.objects.filter(user=user).exists()
    assert not Consent.objects.filter(user=user, withdrawn_at__isnull=True).exists()
    assert Enrolment.objects.filter(user=user).exists()  # academic records kept
    assert AuditLog.objects.filter(action="user.erase").exists()
    assert UserSession.objects.filter(user=user).exists()
    assert not UserSession.objects.filter(user=user, revoked_at__isnull=True).exists()  # all sessions revoked
    assert student_client.get(reverse("privacy:dsr")).status_code == 401  # and the live one is dead
    assert registrar.post(url, {"status": "REJECTED"}).status_code == 409  # closed


def test_registrar_cannot_process_own_request(world, client_for):
    dsr = DataSubjectRequest.objects.create(user=world.registrar, type="ACCESS")
    res = client_for(world.registrar).post(reverse("privacy:dsr-process", args=[dsr.pk]), {"status": "COMPLETED"})
    assert res.status_code == 403


def test_process_validation(world, client_for):
    dsr = DataSubjectRequest.objects.create(user=world.student, type="ACCESS")
    client = client_for(world.registrar)
    assert client.post(reverse("privacy:dsr-process", args=[dsr.pk]), {"status": "OPEN"}).status_code == 400
    missing = reverse("privacy:dsr-process", args=[uuid.uuid4()])
    assert client.post(missing, {"status": "COMPLETED"}).status_code == 404


PW = "Corr3ct-Horse-Battery-9"


def _export_world(world):
    world.student.set_password(PW)
    world.student.save()
    UserProfile.objects.create(user=world.student, national_id="29801011234567", phone="0100",
                               date_of_birth="2000-01-01", address="Cairo")
    UserProfile.objects.create(user=world.student_other, national_id="OTHERID", phone="0",
                               date_of_birth="2000-01-01", address="Giza")


def test_data_export_contains_only_own_data_and_no_secrets(world, client_for):
    _export_world(world)
    res = client_for(world.student).post(reverse("privacy:export"), {"password": PW})
    assert res.status_code == 200
    assert res.data["profile"]["national_id"] == "29801011234567"
    text = str(res.data)
    assert "OTHERID" not in text and world.student_other.email not in text
    assert "answer_key" not in text and "session_key_hash" not in text and "password" not in text
    assert AuditLog.objects.filter(action="data.export", actor=world.student).exists()
    assert res.data["sessions"] and {"ua_family", "last_refreshed_at"} <= set(res.data["sessions"][0])
    assert "device_hash" not in text


def test_data_export_is_not_available_by_get(world, client_for):
    _export_world(world)
    assert client_for(world.student).get(reverse("privacy:export")).status_code == 405


def test_data_export_requires_password(world, client_for):
    _export_world(world)
    client = client_for(world.student)
    assert client.post(reverse("privacy:export"), {}).status_code == 400
    assert client.post(reverse("privacy:export"), {"password": ""}).status_code == 400
    assert not AuditLog.objects.filter(action="data.export", outcome="SUCCESS").exists()


def test_data_export_wrong_password_counts_failure(world, client_for):
    _export_world(world)
    res = client_for(world.student).post(reverse("privacy:export"), {"password": "Wrong-Password-123"})
    assert res.status_code == 400 and "national_id" not in str(res.content)
    world.student.refresh_from_db()
    assert world.student.failed_logins == 1
    assert not AuditLog.objects.filter(action="data.export", outcome="SUCCESS").exists()


def test_data_export_locked_account_gets_429(world, client_for):
    from django.utils import timezone

    _export_world(world)
    client = client_for(world.student)
    User.objects.filter(pk=world.student.pk).update(locked_until=timezone.now() + timezone.timedelta(minutes=5))
    res = client.post(reverse("privacy:export"), {"password": PW})
    assert res.status_code == 429 and "national_id" not in str(res.content)


def test_data_export_blocked_for_staff_without_mfa(world, client_for, settings):
    settings.MFA_REQUIRED_FOR_STAFF = True
    world.registrar.set_password(PW)
    world.registrar.save()
    UserProfile.objects.create(user=world.registrar, national_id="STAFFID", phone="0", date_of_birth="1980-01-01",
                               address="Cairo")
    res = client_for(world.registrar).post(reverse("privacy:export"), {"password": PW})
    assert res.status_code == 403 and "STAFFID" not in str(res.content)
    assert res.json()["error"]["code"] == "mfa_required"  # IsActiveUser gate (SPEC 8.1)
    # a student (no staff role) is not affected by the gate
    _export_world(world)
    assert client_for(world.student).post(reverse("privacy:export"), {"password": PW}).status_code == 200


def test_data_export_reloads_lockout_under_row_lock(world, client_for, monkeypatch):
    """request.user was loaded before parallel step-up failures landed: the view must re-read
    the lockout fields under a row lock before is_locked(), or N parallel guesses all pass."""
    from django.utils import timezone

    from apps.accounts.services import auth as auth_service

    _export_world(world)
    client = client_for(world.student)
    real = auth_service.lock_and_refresh_lockout
    calls = []

    def lock_after_load(user):
        # Simulate a parallel request locking the account after this request loaded request.user.
        User.objects.filter(pk=user.pk).update(locked_until=timezone.now() + timezone.timedelta(minutes=5))
        calls.append(user.pk)
        real(user)

    monkeypatch.setattr(auth_service, "lock_and_refresh_lockout", lock_after_load)
    res = client.post(reverse("privacy:export"), {"password": PW})
    assert calls == [world.student.pk]
    assert res.status_code == 429 and "29801011234567" not in str(res.content)


def test_data_export_throttle_is_per_user_not_per_ip(world, client_for, monkeypatch):
    from django.core.cache import cache

    from apps.accounts.throttles import ClientIPScopedRateThrottle
    from apps.privacy.views import DataExportView

    cache.clear()
    monkeypatch.setattr(ClientIPScopedRateThrottle, "THROTTLE_RATES", {"export": "2/hour"})
    monkeypatch.setattr(DataExportView, "throttle_classes", [ClientIPScopedRateThrottle])
    _export_world(world)
    world.student_other.set_password(PW)
    world.student_other.save()
    first, second = client_for(world.student), client_for(world.student_other)  # same client IP
    url = reverse("privacy:export")
    assert [first.post(url, {"password": PW}).status_code for _ in range(3)] == [200, 200, 429]
    assert second.post(url, {"password": PW}).status_code == 200  # own bucket, not the shared IP's
    cache.clear()


def test_data_export_includes_own_grade_appeals_only(world, client_for):
    from apps.assessment.tests.grade_text_helpers import make_grade
    from apps.assessment.models import GradeChangeRequest

    _export_world(world)
    grade = make_grade(world)
    GradeChangeRequest.objects.create(grade=grade, kind="APPEAL", requested_by=world.student,
                                      reason="my appeal reason", status="REJECTED", decided_by=world.hod_cs,
                                      decision_note="the decision note")
    GradeChangeRequest.objects.create(grade=grade, kind="CORRECTION", requested_by=world.instructor_cs,
                                      reason="someone else's request", proposed_score=3)
    res = client_for(world.student).post(reverse("privacy:export"), {"password": PW})
    assert res.status_code == 200
    rows = res.data["grade_requests"]
    assert len(rows) == 1 and rows[0]["reason"] == "my appeal reason"
    assert rows[0]["decision_note"] == "the decision note"
    assert "someone else's request" not in str(res.data)
    # the instructor's own export must not carry their correction request about the student's grade
    from apps.privacy.services import build_export

    staff = build_export(world.instructor_cs)  # service level: the view adds only step-up auth and the MFA gate
    assert staff["grade_requests"] == []
    assert "someone else's request" not in str(staff)
