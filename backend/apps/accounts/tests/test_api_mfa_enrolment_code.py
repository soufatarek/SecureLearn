"""D26: binding a second factor from a session that never passed one needs an out-of-band code.

Threat: someone who knows (phished, reused, guessed) the password of an account that has no
factor yet signs in, enrols THEIR authenticator and keeps the account (trust on first use).
"""

import hashlib
import time
from types import SimpleNamespace

import pytest
from django.core import mail
from django.core.cache import cache
from rest_framework.test import APIClient

from apps.accounts.models import MfaFactor
from apps.accounts.services import enrolment
from apps.accounts.services import mfa as mfa_service
from apps.audit.models import AuditLog

from .test_api_helpers import (  # noqa: F401
    API,
    PASSWORD,
    add_totp,
    adopt_token,
    clear_state,
    emailed_enrolment_code,
    login,
    make_user,
    totp_code,
)

pytestmark = pytest.mark.django_db

CODE_URL = API + "mfa/enrolment-code/"
CONFIRM_URL = API + "mfa/totp/confirm/"
WA_OPTIONS_URL = API + "mfa/webauthn/register/options/"
WA_VERIFY_URL = API + "mfa/webauthn/register/verify/"
SUBJECT = "Your SecureLearn multi-factor enrolment code"


@pytest.fixture
def mfa_on(settings):
    settings.MFA_REQUIRED_FOR_STAFF = True


def _with_password(user):
    user.set_password(PASSWORD)
    user.save()
    return user


@pytest.fixture
def staff(world, mfa_on):
    return _with_password(world.registrar)


def _password_login(user) -> APIClient:
    client = APIClient()
    res = login(client, email=user.email)
    assert res.status_code == 200 and res.json()["mfa_required"] is False, res.content
    return client


def _start_totp(client) -> str:
    return client.post(API + "mfa/totp/setup/", {}, format="json").json()["secret"]


def _enrolment_mails():
    return [m for m in mail.outbox if m.subject == SUBJECT]


def _fake_attestation(monkeypatch, cred=b"new-cred"):
    monkeypatch.setattr(mfa_service, "verify_registration_response",
                        lambda **kw: SimpleNamespace(credential_id=cred, credential_public_key=b"pk", sign_count=0))


# --------------------------------------------------------------------------- the TOFU attack
def test_password_alone_cannot_bind_a_staff_first_factor(staff):
    attacker = _password_login(staff)  # knows only the password
    secret = _start_totp(attacker)
    for body in ({}, {"enrolment_code": ""}, {"enrolment_code": "guess-" + "x" * 30}):
        res = attacker.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD, **body}, format="json")
        assert res.status_code == 400, body
        assert "enrolment_code" in res.json()["error"]["fields"]
    # asking for a code only mails the account owner (and warns them); the attacker still cannot enrol
    assert attacker.post(CODE_URL, {}, format="json").status_code == 202
    assert len(_enrolment_mails()) == 1 and _enrolment_mails()[0].to == [staff.email]
    assert "someone knows your password" in _enrolment_mails()[0].body
    res = attacker.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD,
                                      "enrolment_code": "guess-" + "y" * 30}, format="json")
    assert res.status_code == 400
    assert not MfaFactor.objects.filter(user=staff).exists()
    staff.refresh_from_db()
    assert staff.mfa_enabled is False
    assert AuditLog.objects.filter(action="mfa.totp.enrol", outcome="DENIED", actor_id=staff.pk).count() == 4
    assert attacker.get(API + "me/profile/").status_code == 403  # still enrolment-only


def test_owner_binds_totp_with_the_emailed_code(staff):
    client = _password_login(staff)
    assert client.post(CODE_URL, {}, format="json").status_code == 202
    code = emailed_enrolment_code()
    secret = _start_totp(client)
    mail.outbox.clear()
    res = client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD, "enrolment_code": code},
                      format="json")
    assert res.status_code == 201, res.content
    staff.refresh_from_db()
    assert staff.mfa_enabled is True
    assert client.get(API + "me/profile/").status_code == 200
    assert [m.subject for m in mail.outbox] == ["Your SecureLearn sign-in methods changed"]
    for action in ("mfa.enrolment_code.request", "mfa.enrolment_code.issued", "mfa.enrolment_code.consumed",
                   "mfa.totp.enrol"):
        assert AuditLog.objects.filter(action=action, outcome="SUCCESS", actor_id=staff.pk).exists(), action
    assert cache.get(f"mfa_enrol_code:{staff.pk}") is None  # burnt


def test_owner_binds_a_passkey_with_the_emailed_code(staff, monkeypatch):
    client = _password_login(staff)
    client.post(CODE_URL, {}, format="json")
    code = emailed_enrolment_code()
    assert client.post(WA_OPTIONS_URL, {}, format="json").status_code == 200
    _fake_attestation(monkeypatch)
    missing = client.post(WA_VERIFY_URL, {"credential": {"id": "x"}, "password": PASSWORD}, format="json")
    assert missing.status_code == 400 and "enrolment_code" in missing.json()["error"]["fields"]
    assert not MfaFactor.objects.filter(user=staff).exists()
    # the missing code did not spend the registration challenge
    ok = client.post(WA_VERIFY_URL, {"credential": {"id": "x"}, "password": PASSWORD, "enrolment_code": code},
                     format="json")
    assert ok.status_code == 201, ok.content
    staff.refresh_from_db()
    assert staff.mfa_enabled is True
    assert AuditLog.objects.filter(action="mfa.enrolment_code.consumed", actor_id=staff.pk).exists()


def test_failed_attestation_does_not_burn_the_code(staff, monkeypatch):
    client = _password_login(staff)
    client.post(CODE_URL, {}, format="json")
    code = emailed_enrolment_code()
    client.post(WA_OPTIONS_URL, {}, format="json")
    monkeypatch.setattr(mfa_service, "verify_registration_response",
                        lambda **kw: (_ for _ in ()).throw(ValueError("bad attestation")))
    body = {"credential": {"id": "x"}, "password": PASSWORD, "enrolment_code": code}
    assert client.post(WA_VERIFY_URL, body, format="json").status_code == 400
    assert enrolment.check_code(staff, code)  # still usable for the retry
    client.post(WA_OPTIONS_URL, {}, format="json")
    _fake_attestation(monkeypatch)
    assert client.post(WA_VERIFY_URL, body, format="json").status_code == 201


# --------------------------------------------------------------------------- code properties
def test_code_is_bound_to_the_account(world, mfa_on):
    registrar, hod = _with_password(world.registrar), _with_password(world.hod_cs)
    r_client = _password_login(registrar)
    r_client.post(CODE_URL, {}, format="json")
    registrar_code = emailed_enrolment_code()
    h_client = _password_login(hod)
    secret = _start_totp(h_client)
    res = h_client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD,
                                      "enrolment_code": registrar_code}, format="json")
    assert res.status_code == 400
    assert not MfaFactor.objects.filter(user=hod).exists()
    assert enrolment.check_code(registrar, registrar_code)  # not consumed by the foreign attempt


def test_code_is_single_use_and_only_its_hash_is_stored(staff):
    code = enrolment.issue_code(staff)
    stored = cache.get(f"mfa_enrol_code:{staff.pk}")
    assert stored == hashlib.sha256(code.encode()).hexdigest() and code not in stored
    assert len(code) >= 24
    assert enrolment.consume_code(staff, code) is True
    assert enrolment.consume_code(staff, code) is False
    assert enrolment.check_code(staff, code) is False


def test_new_code_replaces_the_previous_one(staff):
    first = enrolment.issue_code(staff)
    cache.delete(f"mfa_enrol_sent:{staff.pk}")  # skip the one-per-minute limit
    second = enrolment.issue_code(staff)
    assert first != second
    assert not enrolment.check_code(staff, first)
    assert enrolment.check_code(staff, second)


def test_code_expires(staff, monkeypatch):
    code = enrolment.issue_code(staff)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + enrolment.ENROLMENT_CODE_TTL_SECONDS + 1)
    assert enrolment.check_code(staff, code) is False


def test_malformed_codes_are_rejected_without_error(staff):
    enrolment.issue_code(staff)
    for bad in (None, "", 123, "x" * 129, ["a"]):
        assert enrolment.check_code(staff, bad) is False
    client = _password_login(staff)
    secret = _start_totp(client)
    res = client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD, "enrolment_code": "x" * 129},
                      format="json")
    assert res.status_code == 400


def test_one_mail_per_minute(staff):
    client = _password_login(staff)
    for _ in range(3):
        assert client.post(CODE_URL, {}, format="json").status_code == 202
    assert len(_enrolment_mails()) == 1
    assert AuditLog.objects.filter(action="mfa.enrolment_code.issued", actor_id=staff.pk).count() == 1


def test_code_consumed_by_a_parallel_request_rolls_the_factor_back(staff, monkeypatch):
    client = _password_login(staff)
    client.post(CODE_URL, {}, format="json")
    code = emailed_enrolment_code()
    secret = _start_totp(client)
    monkeypatch.setattr(enrolment, "consume_code", lambda user, c: False)  # lost the race after check_code
    res = client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD, "enrolment_code": code},
                      format="json")
    assert res.status_code == 400 and "enrolment_code" in res.json()["error"]["fields"]
    assert not MfaFactor.objects.filter(user=staff).exists()
    staff.refresh_from_db()
    assert staff.mfa_enabled is False

    client.post(WA_OPTIONS_URL, {}, format="json")
    _fake_attestation(monkeypatch)
    res = client.post(WA_VERIFY_URL, {"credential": {"id": "x"}, "password": PASSWORD, "enrolment_code": code},
                      format="json")
    assert res.status_code == 400
    assert not MfaFactor.objects.filter(user=staff).exists()


# --------------------------------------------------------------------------- scope of the rule
def test_rule_applies_even_when_staff_mfa_is_not_enforced(world, settings, client_for):
    settings.MFA_REQUIRED_FOR_STAFF = False
    staff = _with_password(world.registrar)
    client = client_for(staff)
    secret = _start_totp(client)
    res = client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD}, format="json")
    assert res.status_code == 400 and "enrolment_code" in res.json()["error"]["fields"]


def test_students_need_a_code_too(world, client_for):
    student = _with_password(world.student)
    client = client_for(student)
    secret = _start_totp(client)
    res = client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD}, format="json")
    assert res.status_code == 400 and "enrolment_code" in res.json()["error"]["fields"]
    assert client.post(CODE_URL, {}, format="json").status_code == 202
    assert _enrolment_mails()[0].to == [student.email]
    ok = client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD,
                                   "enrolment_code": emailed_enrolment_code()}, format="json")
    assert ok.status_code == 201


def _mfa_login(user, secret) -> APIClient:
    client = APIClient()
    assert login(client, email=user.email).json()["mfa_required"] is True
    assert adopt_token(client, client.post(API + "login/mfa/totp/", {"code": totp_code(secret)}, format="json")).status_code == 200
    return client


def test_session_that_passed_mfa_adds_factors_without_code(world, monkeypatch):
    staff = _with_password(world.registrar)
    client = _mfa_login(staff, add_totp(staff))
    assert client.post(CODE_URL, {}, format="json").status_code == 409
    client.post(WA_OPTIONS_URL, {}, format="json")
    _fake_attestation(monkeypatch)
    assert client.post(WA_VERIFY_URL, {"credential": {"id": "x"}, "password": PASSWORD},
                       format="json").status_code == 201


def test_session_that_bound_a_factor_with_a_code_is_verified(staff, monkeypatch):
    client = _password_login(staff)
    client.post(CODE_URL, {}, format="json")
    secret = _start_totp(client)
    assert client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD,
                                     "enrolment_code": emailed_enrolment_code()}, format="json").status_code == 201
    client.post(WA_OPTIONS_URL, {}, format="json")
    _fake_attestation(monkeypatch)
    assert client.post(WA_VERIFY_URL, {"credential": {"id": "x"}, "password": PASSWORD},
                       format="json").status_code == 201


def test_unverified_session_of_an_account_with_a_factor_needs_a_code(world, client_for, monkeypatch):
    """E.g. a session from before D26, or one whose factor-less login predates the factor."""
    staff = _with_password(world.registrar)
    add_totp(staff)
    client = client_for(staff)  # never passed the second factor
    client.post(WA_OPTIONS_URL, {}, format="json")
    _fake_attestation(monkeypatch)
    res = client.post(WA_VERIFY_URL, {"credential": {"id": "x"}, "password": PASSWORD}, format="json")
    assert res.status_code == 400 and "enrolment_code" in res.json()["error"]["fields"]
    assert client.post(CODE_URL, {}, format="json").status_code == 202


def test_verified_flag_does_not_survive_a_new_login(world):
    staff = _with_password(world.registrar)
    client = _mfa_login(staff, add_totp(staff))
    student = _with_password(world.student)
    assert login(client, email=student.email).json()["mfa_required"] is False  # same browser, password only
    secret = _start_totp(client)
    res = client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD}, format="json")
    assert res.status_code == 400 and "enrolment_code" in res.json()["error"]["fields"]


def test_code_request_needs_a_session(api_client):
    assert api_client.post(CODE_URL, {}, format="json").status_code == 401


# --------------------------------------------------------------------------- races (review finding HIGH 1)
def _inflight_attacker(staff):
    attacker = _password_login(staff)
    return attacker, _start_totp(attacker)


def test_request_queued_behind_the_owners_enrolment_cannot_bind_without_code(staff, monkeypatch):
    """The attacker's confirm waits on the user row lock while the owner's code-backed enrolment
    commits (factor + revocation of other sessions). It must not bind a factor."""
    from apps.accounts import views
    from apps.accounts.services.sessions import revoke_user_sessions

    attacker, secret = _inflight_attacker(staff)
    real = views.auth_service.lock_and_refresh_lockout
    fired = []

    def owner_commits_first(user):
        if not fired:
            fired.append(1)
            add_totp(staff)
            revoke_user_sessions(staff, reason="ADMIN")
        return real(user)

    monkeypatch.setattr(views.auth_service, "lock_and_refresh_lockout", owner_commits_first)
    res = attacker.post(CONFIRM_URL, {"code": totp_code(secret, 1), "password": PASSWORD}, format="json")
    assert res.status_code == 401, res.content  # its session was revoked while it waited
    assert MfaFactor.objects.filter(user=staff).count() == 1
    assert AuditLog.objects.filter(action="mfa.totp.enrol", outcome="DENIED", actor_id=staff.pk).exists()


def test_factor_existing_now_does_not_waive_the_code(staff, monkeypatch):
    """Same race without the revocation: the session-bound rule alone still refuses."""
    from apps.accounts import views

    attacker, secret = _inflight_attacker(staff)
    real = views.auth_service.lock_and_refresh_lockout
    fired = []

    def owner_factor_appears(user):
        if not fired:
            fired.append(1)
            add_totp(staff)
        return real(user)

    monkeypatch.setattr(views.auth_service, "lock_and_refresh_lockout", owner_factor_appears)
    res = attacker.post(CONFIRM_URL, {"code": totp_code(secret, 1), "password": PASSWORD}, format="json")
    assert res.status_code == 400 and "enrolment_code" in res.json()["error"]["fields"]
    assert MfaFactor.objects.filter(user=staff).count() == 1


def test_revoked_session_cannot_use_step_up(staff):
    from apps.accounts.services.sessions import revoke_user_sessions

    client = _password_login(staff)
    secret = _start_totp(client)
    revoke_user_sessions(staff, reason="ADMIN")
    res = client.post(CONFIRM_URL, {"code": totp_code(secret), "password": PASSWORD}, format="json")
    assert res.status_code == 401


# --------------------------------------------------------------------------- delivery (LOW 3, LOW 4)
def test_task_skips_inactive_accounts(staff):
    from apps.accounts.tasks import send_mfa_enrolment_email

    staff.status = "SUSPENDED"
    staff.save()
    send_mfa_enrolment_email(str(staff.pk))
    assert _enrolment_mails() == []
    assert cache.get(f"mfa_enrol_code:{staff.pk}") is None


def test_send_failure_withdraws_the_code_so_a_retry_sends(staff, monkeypatch):
    from apps.accounts.services import notifications
    from apps.accounts.tasks import send_mfa_enrolment_email

    real = notifications.send_enrolment_code

    def smtp_down(email, code):
        raise ConnectionRefusedError("smtp down")

    monkeypatch.setattr(notifications, "send_enrolment_code", smtp_down)
    with pytest.raises(OSError):
        send_mfa_enrolment_email.run(str(staff.pk))
    assert cache.get(f"mfa_enrol_code:{staff.pk}") is None
    assert cache.get(f"mfa_enrol_sent:{staff.pk}") is None
    assert not AuditLog.objects.filter(action="mfa.enrolment_code.issued").exists()
    monkeypatch.setattr(notifications, "send_enrolment_code", real)
    send_mfa_enrolment_email.run(str(staff.pk))  # what the autoretry does
    assert len(_enrolment_mails()) == 1
    assert enrolment.check_code(staff, emailed_enrolment_code())
    assert cache.get(f"mfa_enrol_hour:{staff.pk}") == 1  # the failed attempt does not count


def test_at_most_five_codes_per_hour(staff):
    codes = []
    for _ in range(7):
        cache.delete(f"mfa_enrol_sent:{staff.pk}")  # step past the one-per-minute limit
        codes.append(enrolment.issue_code(staff))
    assert all(codes[:5]) and codes[5:] == [None, None]
    assert enrolment.check_code(staff, codes[4])  # the last issued code stays valid
