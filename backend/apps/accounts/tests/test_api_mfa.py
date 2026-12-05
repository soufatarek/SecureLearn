"""TOTP and WebAuthn: login second step, enrolment, removal, abuse cases."""

import json
from types import SimpleNamespace

import pyotp
import pytest
from django.core import mail
from rest_framework.test import APIClient
from webauthn.helpers import bytes_to_base64url

from apps.accounts.models import MfaFactor, MfaType, User, UserSession
from apps.accounts.services import mfa as mfa_service
from apps.audit.models import AuditLog

from .test_api_helpers import (  # noqa: F401
    API,
    PASSWORD,
    add_totp,
    adopt_token,
    clear_state,
    issue_enrolment_code,
    login,
    make_user,
    totp_code,
)

pytestmark = pytest.mark.django_db


def totp_login(client, code):
    return client.post(API + "login/mfa/totp/", {"code": code}, format="json")


# --------------------------------------------------------------------------- TOTP login
def test_totp_without_preauth_is_401(api_client):
    assert totp_login(api_client, "123456").status_code == 401


def test_wrong_totp_is_generic_and_audited(api_client):
    user = make_user()
    add_totp(user)
    login(api_client)
    res = totp_login(api_client, "000000")
    assert res.status_code == 400
    assert res.json()["error"]["code"] == "invalid_credentials"
    assert api_client.get(API + "me/").status_code == 401
    assert AuditLog.objects.filter(action="auth.mfa", outcome="DENIED").exists()


def test_malformed_code_rejected(api_client):
    user = make_user()
    add_totp(user)
    login(api_client)
    for bad in ("12345", "abcdef", "1234567", " ", "12 345"):
        assert totp_login(api_client, bad).status_code == 400


def test_totp_replay_rejected(api_client):
    user = make_user()
    secret = add_totp(user)
    login(api_client)
    code = totp_code(secret)
    assert totp_login(api_client, code).status_code == 200
    other = APIClient()
    login(other)
    assert totp_login(other, code).status_code == 400  # same time-step cannot be used twice
    assert totp_login(other, totp_code(secret, 1)).status_code == 200  # next step is fine


def test_five_wrong_codes_drop_preauth(api_client):
    user = make_user()
    secret = add_totp(user)
    login(api_client)
    last = None
    for _ in range(5):
        last = totp_login(api_client, "000000")
    assert last.json()["error"]["fields"]["restart_login"] is True
    # even the right code no longer works: password must be re-entered
    assert totp_login(api_client, totp_code(secret)).status_code == 401


def test_mfa_failures_count_towards_account_lockout(api_client):
    user = make_user()
    add_totp(user)
    for _ in range(2):  # two rounds of preauth + wrong codes: 10 failures overall
        login(api_client)
        for _ in range(5):
            totp_login(api_client, "000000")
    user.refresh_from_db()
    assert user.locked_until is not None


def test_preauth_expires(api_client, settings):
    user = make_user()
    secret = add_totp(user)
    settings.MFA_PREAUTH_TTL_SECONDS = -1
    login(api_client)
    assert totp_login(api_client, totp_code(secret)).status_code == 401


def test_preauth_user_cannot_use_another_users_factor(api_client):
    alice = make_user()
    bob = make_user("bob@example.org")
    add_totp(alice)
    bob_secret = add_totp(bob)
    login(api_client)
    assert totp_login(api_client, totp_code(bob_secret)).status_code == 400


# --------------------------------------------------------------------------- TOTP enrolment
def test_totp_setup_confirm_flow(client_for):
    user = make_user()
    client = client_for(user)
    other = client_for(user)  # a second session that must be revoked
    setup = client.post(API + "mfa/totp/setup/", {}, format="json")
    assert setup.status_code == 200
    body = setup.json()
    assert body["otpauth_uri"].startswith("otpauth://totp/") and "secret=" in body["otpauth_uri"]
    assert not MfaFactor.objects.filter(user=user).exists()  # nothing stored until confirmed
    bad = client.post(API + "mfa/totp/confirm/", {"code": "000000", "password": PASSWORD}, format="json")
    assert bad.status_code == 400
    mail.outbox.clear()
    ok = client.post(API + "mfa/totp/confirm/", {"code": totp_code(body["secret"]), "password": PASSWORD,
                                                 "enrolment_code": issue_enrolment_code(user)}, format="json")
    assert ok.status_code == 201
    assert set(ok.json()) == {"id", "type", "created_at"}
    user.refresh_from_db()
    assert user.mfa_enabled is True
    assert other.get(API + "me/").status_code == 401  # other sessions revoked
    assert client.get(API + "me/").status_code == 200  # current session survives
    assert any("sign-in methods" in m.subject for m in mail.outbox)
    assert AuditLog.objects.filter(action="mfa.totp.enrol", outcome="SUCCESS", actor_id=user.pk).exists()
    factors = client.get(API + "mfa/factors/").json()
    assert len(factors) == 1 and set(factors[0]) == {"id", "type", "created_at"}
    # secret never returned again
    assert body["secret"] not in json.dumps(factors)
    # a second TOTP is refused
    assert client.post(API + "mfa/totp/setup/", {}, format="json").status_code == 409


def test_totp_confirm_without_setup_is_400(client_for):
    client = client_for(make_user())
    assert client.post(API + "mfa/totp/confirm/", {"code": "123456", "password": PASSWORD},
                       format="json").status_code == 400


def test_factor_list_is_scoped_to_self(client_for):
    alice, bob = make_user(), make_user("bob@example.org")
    add_totp(bob)
    assert client_for(alice).get(API + "mfa/factors/").json() == []


# --------------------------------------------------------------------------- removal
def test_remove_factor_requires_password(client_for):
    user = make_user()
    add_totp(user)
    factor = user.mfa_factors.get()
    client = client_for(user)
    url = f"{API}mfa/factors/{factor.pk}/"
    assert client.delete(url, {}, format="json").status_code == 400
    wrong = client.delete(url, {"password": "wrong-password-123"}, format="json")
    assert wrong.status_code == 400
    assert MfaFactor.objects.filter(pk=factor.pk).exists()
    assert client.delete(url, {"password": PASSWORD}, format="json").status_code == 204
    user.refresh_from_db()
    assert user.mfa_enabled is False
    assert AuditLog.objects.filter(action="mfa.remove", outcome="SUCCESS").exists()
    assert AuditLog.objects.filter(action="mfa.remove", outcome="DENIED").exists()


def test_cannot_remove_someone_elses_factor(client_for):
    alice, bob = make_user(), make_user("bob@example.org")
    add_totp(bob)
    factor = bob.mfa_factors.get()
    res = client_for(alice).delete(f"{API}mfa/factors/{factor.pk}/", {"password": PASSWORD}, format="json")
    assert res.status_code == 404
    assert MfaFactor.objects.filter(pk=factor.pk).exists()


def test_staff_cannot_remove_last_factor(client_for, world):
    world.registrar.set_password(PASSWORD)
    world.registrar.save()
    add_totp(world.registrar)
    factor = world.registrar.mfa_factors.get()
    res = client_for(world.registrar).delete(f"{API}mfa/factors/{factor.pk}/", {"password": PASSWORD}, format="json")
    assert res.status_code == 409
    assert res.json()["error"]["code"] == "conflict"
    assert MfaFactor.objects.filter(pk=factor.pk).exists()


# --------------------------------------------------------------------------- WebAuthn
def add_passkey(user, sign_count=1):
    cid = bytes_to_base64url(b"credential-id-1")
    secret = json.dumps({"public_key": bytes_to_base64url(b"pubkey"), "sign_count": sign_count, "transports": []})
    factor = MfaFactor.objects.create(user=user, type=MfaType.WEBAUTHN, secret=secret, credential_id=cid)
    user.mfa_enabled = True
    user.save(update_fields=["mfa_enabled"])
    return factor, cid


def test_webauthn_login_flow(api_client, monkeypatch):
    user = make_user()
    factor, cid = add_passkey(user)
    assert login(api_client).json() == {"mfa_required": True, "methods": ["webauthn"]}
    opts = api_client.post(API + "login/mfa/webauthn/options/", {}, format="json")
    assert opts.status_code == 200
    options = opts.json()["options"]
    assert options["rpId"] == "localhost" and options["allowCredentials"][0]["id"] == cid
    monkeypatch.setattr(mfa_service, "verify_authentication_response", lambda **kw: SimpleNamespace(new_sign_count=7))
    res = adopt_token(api_client, api_client.post(API + "login/mfa/webauthn/verify/", {"credential": {"id": cid}}, format="json"))
    assert res.status_code == 200
    assert api_client.get(API + "me/").status_code == 200
    factor.refresh_from_db()
    assert json.loads(factor.secret)["sign_count"] == 7


def test_webauthn_sign_count_regression_rejected(api_client, monkeypatch):
    user = make_user()
    factor, cid = add_passkey(user, sign_count=10)
    login(api_client)
    api_client.post(API + "login/mfa/webauthn/options/", {}, format="json")
    monkeypatch.setattr(mfa_service, "verify_authentication_response", lambda **kw: SimpleNamespace(new_sign_count=10))
    res = api_client.post(API + "login/mfa/webauthn/verify/", {"credential": {"id": cid}}, format="json")
    assert res.status_code == 400
    assert api_client.get(API + "me/").status_code == 401
    factor.refresh_from_db()
    assert json.loads(factor.secret)["sign_count"] == 10


def test_webauthn_library_rejection_and_challenge_single_use(api_client, monkeypatch):
    user = make_user()
    _, cid = add_passkey(user)
    login(api_client)
    api_client.post(API + "login/mfa/webauthn/options/", {}, format="json")

    def reject(**kw):
        raise ValueError("bad signature")

    monkeypatch.setattr(mfa_service, "verify_authentication_response", reject)
    assert api_client.post(API + "login/mfa/webauthn/verify/", {"credential": {"id": cid}},
                           format="json").status_code == 400
    # challenge was consumed by the failed attempt: a replay needs fresh options
    monkeypatch.setattr(mfa_service, "verify_authentication_response", lambda **kw: SimpleNamespace(new_sign_count=9))
    again = api_client.post(API + "login/mfa/webauthn/verify/", {"credential": {"id": cid}}, format="json")
    assert again.status_code == 400
    assert api_client.get(API + "me/").status_code == 401


def test_webauthn_unknown_credential_and_no_preauth(api_client):
    user = make_user()
    add_passkey(user)
    assert api_client.post(API + "login/mfa/webauthn/options/", {}, format="json").status_code == 401
    login(api_client)
    api_client.post(API + "login/mfa/webauthn/options/", {}, format="json")
    res = api_client.post(API + "login/mfa/webauthn/verify/", {"credential": {"id": "AAAA"}}, format="json")
    assert res.status_code == 400


def test_webauthn_options_for_totp_only_user_is_400(api_client):
    user = make_user()
    add_totp(user)
    login(api_client)
    assert api_client.post(API + "login/mfa/webauthn/options/", {}, format="json").status_code == 400


def test_webauthn_registration_flow(client_for, monkeypatch):
    user = make_user()
    client = client_for(user)
    other = client_for(user)
    opts = client.post(API + "mfa/webauthn/register/options/", {}, format="json")
    assert opts.status_code == 200
    assert opts.json()["options"]["rp"]["id"] == "localhost"
    monkeypatch.setattr(
        mfa_service, "verify_registration_response",
        lambda **kw: SimpleNamespace(credential_id=b"new-cred", credential_public_key=b"pk", sign_count=0))
    res = client.post(API + "mfa/webauthn/register/verify/",
                      {"credential": {"id": "x", "response": {"transports": ["usb", 5]}}, "password": PASSWORD,
                       "enrolment_code": issue_enrolment_code(user)}, format="json")
    assert res.status_code == 201
    factor = user.mfa_factors.get()
    assert factor.type == MfaType.WEBAUTHN and factor.credential_id == bytes_to_base64url(b"new-cred")
    assert json.loads(factor.secret)["transports"] == ["usb"]
    user.refresh_from_db()
    assert user.mfa_enabled is True
    assert other.get(API + "me/").status_code == 401
    # challenge is single use
    again = client.post(API + "mfa/webauthn/register/verify/", {"credential": {"id": "x"}, "password": PASSWORD}, format="json")
    assert again.status_code == 400


def test_webauthn_registration_rejected_by_library_or_duplicate(client_for, monkeypatch):
    alice, bob = make_user(), make_user("bob@example.org")
    _, cid = add_passkey(bob)
    client = client_for(alice)
    client.post(API + "mfa/webauthn/register/options/", {}, format="json")

    def reject(**kw):
        raise ValueError("bad attestation")

    monkeypatch.setattr(mfa_service, "verify_registration_response", reject)
    assert client.post(API + "mfa/webauthn/register/verify/", {"credential": {"id": "x"}, "password": PASSWORD},
                       format="json").status_code == 400
    client.post(API + "mfa/webauthn/register/options/", {}, format="json")
    monkeypatch.setattr(mfa_service, "verify_registration_response",
                        lambda **kw: SimpleNamespace(credential_id=b"credential-id-1", credential_public_key=b"k",
                                                     sign_count=0))
    assert client.post(API + "mfa/webauthn/register/verify/", {"credential": {"id": "x"}, "password": PASSWORD},
                       format="json").status_code == 400
    assert not alice.mfa_factors.exists()


def test_registration_requires_authentication(api_client):
    assert api_client.post(API + "mfa/webauthn/register/options/", {}, format="json").status_code == 401
    assert api_client.post(API + "mfa/webauthn/register/verify/", {"credential": {}}, format="json").status_code == 401


def test_sessions_of_enrolling_user_survive_only_current(client_for):
    user = make_user()
    client = client_for(user)
    client_for(user)
    secret = pyotp.random_base32()
    client.post(API + "mfa/totp/setup/", {}, format="json")
    # use the real pending secret via the session
    secret = client.session["_sl_totp_pending"]
    client.post(API + "mfa/totp/confirm/", {"code": totp_code(secret), "password": PASSWORD,
                                            "enrolment_code": issue_enrolment_code(user)}, format="json")
    assert UserSession.objects.filter(user=user, revoked_at__isnull=True).count() == 1


# --------------------------------------------------------------------------- step-up: enrolment and lockout
def test_totp_confirm_requires_password(client_for):
    user = make_user()
    client = client_for(user)
    secret = client.post(API + "mfa/totp/setup/", {}, format="json").json()["secret"]
    url = API + "mfa/totp/confirm/"
    assert client.post(url, {"code": totp_code(secret)}, format="json").status_code == 400  # no password
    assert not MfaFactor.objects.filter(user=user).exists()
    wrong = client.post(url, {"code": totp_code(secret), "password": "wrong-password-123"}, format="json")
    assert wrong.status_code == 400 and "password" in wrong.json()["error"]["fields"]
    assert not MfaFactor.objects.filter(user=user).exists()
    user.refresh_from_db()
    assert user.failed_logins == 1
    assert client.post(url, {"code": totp_code(secret), "password": PASSWORD,
                             "enrolment_code": issue_enrolment_code(user)}, format="json").status_code == 201


def test_webauthn_register_requires_password(client_for, monkeypatch):
    user = make_user()
    client = client_for(user)
    client.post(API + "mfa/webauthn/register/options/", {}, format="json")
    monkeypatch.setattr(
        mfa_service, "verify_registration_response",
        lambda **kw: SimpleNamespace(credential_id=b"new-cred", credential_public_key=b"pk", sign_count=0))
    url = API + "mfa/webauthn/register/verify/"
    assert client.post(url, {"credential": {"id": "x"}}, format="json").status_code == 400
    wrong = client.post(url, {"credential": {"id": "x"}, "password": "wrong-password-123"}, format="json")
    assert wrong.status_code == 400
    assert not user.mfa_factors.exists()
    user.refresh_from_db()
    assert user.failed_logins == 1
    # the challenge was not consumed by the rejected attempts
    ok = client.post(url, {"credential": {"id": "x"}, "password": PASSWORD,
                           "enrolment_code": issue_enrolment_code(user)}, format="json")
    assert ok.status_code == 201


def test_locked_account_cannot_guess_password_on_mfa_steps(client_for):
    user = make_user()
    add_totp(user)
    factor = user.mfa_factors.get()
    client = client_for(user)
    url = f"{API}mfa/factors/{factor.pk}/"
    for _ in range(5):
        assert client.delete(url, {"password": "wrong-password-123"}, format="json").status_code == 400
    res = client.delete(url, {"password": PASSWORD}, format="json")  # correct, but locked
    assert res.status_code == 429 and res.json()["error"]["code"] == "locked"
    assert MfaFactor.objects.filter(pk=factor.pk).exists()


def test_locked_account_cannot_enrol_factor(client_for):
    user = make_user()
    client = client_for(user)
    secret = client.post(API + "mfa/totp/setup/", {}, format="json").json()["secret"]
    url = API + "mfa/totp/confirm/"
    for _ in range(5):
        client.post(url, {"code": "000000", "password": "wrong-password-123"}, format="json")
    res = client.post(url, {"code": totp_code(secret), "password": PASSWORD}, format="json")
    assert res.status_code == 429
    assert not MfaFactor.objects.filter(user=user).exists()


def test_step_up_sees_a_lock_set_by_a_parallel_request(client_for, monkeypatch):
    import datetime

    from django.utils import timezone

    from apps.accounts.services import auth as auth_service

    user = make_user()
    add_totp(user)
    factor = user.mfa_factors.get()
    client = client_for(user)
    real = auth_service.lock_and_refresh_lockout

    def parallel_lock_lands_first(u):
        User.objects.filter(pk=u.pk).update(failed_logins=5,
                                            locked_until=timezone.now() + datetime.timedelta(minutes=15))
        real(u)

    monkeypatch.setattr(auth_service, "lock_and_refresh_lockout", parallel_lock_lands_first)
    res = client.delete(f"{API}mfa/factors/{factor.pk}/", {"password": PASSWORD}, format="json")
    assert res.status_code == 429 and res.json()["error"]["code"] == "locked"
    assert MfaFactor.objects.filter(pk=factor.pk).exists()
