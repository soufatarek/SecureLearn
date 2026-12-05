"""MFA recovery codes (WP4a, D37): format, storage, single use, login, regeneration, enrolment (D26)."""

import re

import pytest
from django.core import mail
from rest_framework.test import APIClient

from apps.accounts.models import MfaRecoveryCode, UserSession
from apps.accounts.services import recovery
from apps.audit.models import AuditLog

from .test_api_helpers import (  # noqa: F401
    API,
    NEW_PASSWORD,
    PASSWORD,
    add_totp,
    clear_state,
    login,
    make_user,
    totp_code,
)

pytestmark = pytest.mark.django_db
CODE_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$")
URL = API + "mfa/recovery-codes/"


def _signed_in(user=None) -> tuple[APIClient, object]:
    user = user or make_user()
    if not user.mfa_enabled:
        add_totp(user)
    client = APIClient()
    from apps.core.testing import login as force_login

    force_login(client, user)
    return client, user


def _generate(client, password=PASSWORD):
    return client.post(URL, {"password": password}, format="json")


def _recovery_login(client, code):
    return client.post(API + "login/mfa/recovery/", {"code": code}, format="json")


def _preauth(email="alice@example.org") -> APIClient:
    client = APIClient()
    res = login(client, email=email)
    assert res.status_code == 200 and res.json()["mfa_required"] is True
    return client


def test_generate_returns_ten_distinct_codes_in_format():
    client, user = _signed_in()
    res = _generate(client)
    assert res.status_code == 200
    codes = res.json()["codes"]
    assert len(codes) == 10 and len(set(codes)) == 10
    assert all(CODE_RE.match(c) for c in codes), codes
    assert client.get(URL).json()["remaining"] == 10


def test_hashes_are_argon2id_19mib_t2_and_no_raw_code_is_stored_or_audited():
    client, user = _signed_in()
    codes = _generate(client).json()["codes"]
    rows = list(MfaRecoveryCode.objects.filter(user=user))
    assert len(rows) == 10
    for row in rows:
        assert row.code_hash.startswith("argon2$argon2id$") and "m=19456,t=2,p=1" in row.code_hash
    stored = " ".join(r.code_hash for r in rows)
    audit_text = " ".join(f"{a.action}{a.object_type}{a.object_id}{a.actor_role}" for a in AuditLog.objects.all())
    mails = " ".join(m.subject + m.body for m in mail.outbox)
    for code in codes:
        plain = code.replace("-", "")
        assert code not in stored and plain not in stored
        assert code not in audit_text and plain not in audit_text
        assert code not in mails and plain not in mails
    assert AuditLog.objects.filter(action="mfa.recovery_codes.generate", actor=user).exists()


def test_generating_sends_a_notice_without_the_codes():
    client, _ = _signed_in()
    _generate(client)
    notice = [m for m in mail.outbox if "recovery codes" in m.subject]
    assert notice and "XXXX" not in notice[0].body


def test_generate_requires_password_and_mfa_account():
    client, user = _signed_in()
    assert _generate(client, "wrong-password-123").status_code == 400
    assert MfaRecoveryCode.objects.filter(user=user).count() == 0
    assert client.post(URL, {}, format="json").status_code == 400
    assert client.post(URL, {"password": PASSWORD, "extra": 1}, format="json").status_code == 400
    plain, plain_user = _signed_in(make_user(email="bob@example.org"))
    plain_user.mfa_factors.all().delete()
    plain_user.mfa_enabled = False
    plain_user.save()
    assert _generate(plain).status_code == 409
    assert APIClient().post(URL, {"password": PASSWORD}, format="json").status_code in (401, 403)


def test_login_with_recovery_code_succeeds_once():
    user = make_user()
    add_totp(user)
    client, _ = _signed_in(user)
    codes = _generate(client).json()["codes"]
    me = _preauth()
    res = _recovery_login(me, codes[0])
    assert res.status_code == 200 and res.json()["mfa_required"] is False and "access_token" in res.json()
    me.credentials(HTTP_AUTHORIZATION=f"Bearer {res.json()['access_token']}")
    assert me.get(API + "me/").status_code == 200
    assert recovery.remaining(user) == 9
    assert AuditLog.objects.filter(action="auth.mfa.recovery", outcome="SUCCESS", actor=user).exists()
    assert any("recovery code was used" in m.subject for m in mail.outbox)
    # the same code a second time fails
    again = _preauth()
    assert _recovery_login(again, codes[0]).status_code == 400
    assert AuditLog.objects.filter(action="auth.mfa.recovery", outcome="DENIED", actor=user).exists()
    # a different one still works
    assert _recovery_login(again, codes[1]).status_code == 200


def test_login_methods_list_recovery_only_when_codes_remain():
    user = make_user()
    add_totp(user)
    first = APIClient().post(API + "login/", {"email": user.email, "password": PASSWORD}, format="json")
    assert first.json()["methods"] == ["totp"]
    client, _ = _signed_in(user)
    _generate(client)
    second = APIClient().post(API + "login/", {"email": user.email, "password": PASSWORD}, format="json")
    assert second.json()["methods"] == ["totp", "recovery"]


def test_lowercase_and_spaced_input_is_accepted():
    user = make_user()
    add_totp(user)
    client, _ = _signed_in(user)
    codes = _generate(client).json()["codes"]
    sloppy = codes[0].lower().replace("-", " ")
    assert _recovery_login(_preauth(), sloppy).status_code == 200
    assert _recovery_login(_preauth(), "  " + codes[1].replace("-", "").lower() + " ").status_code == 200
    assert recovery.normalise("oIl0-0000-0000-0000") == "0110000000000000"
    assert recovery.normalise("short") is None and recovery.normalise(None) is None
    assert recovery.normalise("U" * 16) is None  # U is not in the alphabet


def test_five_wrong_codes_drop_preauth():
    user = make_user()
    add_totp(user)
    client, _ = _signed_in(user)
    codes = _generate(client).json()["codes"]
    me = _preauth()
    last = None
    for bad in ("not-a-code", "0000-0000-0000-0000", "0000-0000-0000-0001", "ZZZZ-ZZZZ-ZZZZ-ZZZZ", "1"):
        last = _recovery_login(me, bad)
        assert last.status_code == 400
    assert last.json()["error"]["fields"]["restart_login"] is True
    assert _recovery_login(me, codes[0]).status_code == 401  # pre-auth is gone: the password is needed again


def test_recovery_login_without_preauth_is_401():
    assert _recovery_login(APIClient(), "0000-0000-0000-0000").status_code == 401


def test_regenerating_invalidates_the_old_codes():
    user = make_user()
    add_totp(user)
    client, _ = _signed_in(user)
    old = _generate(client).json()["codes"]
    new = _generate(client).json()["codes"]
    assert set(old).isdisjoint(new) and recovery.remaining(user) == 10
    assert _recovery_login(_preauth(), old[0]).status_code == 400
    assert _recovery_login(_preauth(), new[0]).status_code == 200


def test_removing_the_last_factor_deletes_the_codes():
    user = make_user()
    add_totp(user)
    client, _ = _signed_in(user)
    _generate(client)
    factor = user.mfa_factors.get()
    res = client.delete(API + f"mfa/factors/{factor.pk}/", {"password": PASSWORD}, format="json")
    assert res.status_code == 204
    assert recovery.remaining(user) == 0


def test_codes_are_only_returned_in_the_generate_response():
    client, _ = _signed_in()
    codes = _generate(client).json()["codes"]
    listing = client.get(URL)
    assert set(listing.json()) == {"remaining", "generated_at"}
    assert not any(c in listing.content.decode() for c in codes)


def test_recovery_login_can_then_bind_a_new_totp_without_an_enrolment_code():
    """D26: a recovery code counts as a second factor, so the session is MFA-verified."""
    user = make_user()
    add_totp(user)
    client, _ = _signed_in(user)
    codes = _generate(client).json()["codes"]
    me = _preauth()
    res = _recovery_login(me, codes[0])
    assert res.status_code == 200
    me.credentials(HTTP_AUTHORIZATION=f"Bearer {res.json()['access_token']}")
    # lost authenticator: remove it (this deletes the codes), then bind a fresh one
    old = user.mfa_factors.get()
    assert me.delete(API + f"mfa/factors/{old.pk}/", {"password": PASSWORD}, format="json").status_code == 204
    setup = me.post(API + "mfa/totp/setup/", {}, format="json")
    assert setup.status_code == 200
    confirm = me.post(API + "mfa/totp/confirm/", {"code": totp_code(setup.json()["secret"]), "password": PASSWORD},
                      format="json")  # no enrolment_code
    assert confirm.status_code == 201, confirm.content
    user.refresh_from_db()
    assert user.mfa_enabled is True


def test_a_malformed_body_is_not_counted_as_a_guess():
    user = make_user()
    add_totp(user)
    client, _ = _signed_in(user)
    codes = _generate(client).json()["codes"]
    me = _preauth()
    for _ in range(6):
        assert me.post(API + "login/mfa/recovery/", {"nope": 1}, format="json").status_code == 400
    assert _recovery_login(me, codes[0]).status_code == 200


def test_codes_are_deleted_whenever_mfa_becomes_disabled():
    """Any path that leaves the account without a factor drops the codes (M1), not just the delete endpoint."""
    from apps.accounts.views import _mfa_changed

    user = make_user()
    add_totp(user)
    recovery.generate(user)
    user.mfa_factors.all().delete()
    request = APIClient().post(API + "login/", {}, format="json").wsgi_request  # any request object
    request.session = {}
    from unittest import mock

    with mock.patch("apps.accounts.views.revoke_user_sessions"), mock.patch(
            "apps.accounts.views.current_session_id", return_value=None), mock.patch(
            "apps.accounts.views.auth_service.rotate_current_session"), mock.patch(
            "apps.accounts.views.record"):
        _mfa_changed(request, user, "mfa.remove", "x")
    assert recovery.remaining(user) == 0
