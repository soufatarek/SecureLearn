"""WP3 access-token conformance (SRS M06-03/04/06, D32): format, session binding, forgery,
revocation, CSRF and cookie attributes."""

import base64
import hashlib
import hmac
import json
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings
from django.core import mail
from rest_framework.test import APIClient

from apps.accounts.models import RevokeReason, UserSession
from apps.accounts.services import tokens
from apps.audit.models import AuditLog

from .test_api_helpers import API, NEW_PASSWORD, PASSWORD, clear_state, login, make_user  # noqa: F401
from .test_api_passwords import confirm, request_reset, token_from_mail

pytestmark = pytest.mark.django_db

ME = API + "me/"
CLAIMS = {"iss", "aud", "sub", "sid", "jti", "iat", "nbf", "exp"}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _parts(token):
    header, payload, sig = token.split(".")
    return json.loads(base64.urlsafe_b64decode(header + "==")), json.loads(base64.urlsafe_b64decode(payload + "==")), sig


def _claims(**override) -> dict:
    now = int(time.time())
    base = {"iss": settings.JWT_ISSUER, "aud": settings.JWT_AUDIENCE, "sub": str(uuid.uuid4()),
            "sid": str(uuid.uuid4()), "jti": uuid.uuid4().hex, "iat": now, "nbf": now, "exp": now + 600}
    base.update(override)
    return {k: v for k, v in base.items() if v is not None}


def _private():
    return tokens.signing_key()


def _signed(claims, headers=None, key=None):
    kid, private = _private()
    hdr = {"typ": "at+jwt", "kid": kid, **(headers or {})}
    return jwt.encode(claims, key or private, algorithm="EdDSA", headers=hdr)


def _raw(header: dict, payload: dict, sign=lambda signing_input: b"") -> str:
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{h}.{p}.{_b64(sign(f'{h}.{p}'.encode()))}"


@pytest.fixture
def user():
    return make_user()


@pytest.fixture
def signed_in(api_client, user):
    res = login(api_client)
    assert res.status_code == 200
    return api_client, res


def _with(client_for, user, token):
    """A client with the user's live session but ``token`` as the bearer."""
    client = client_for(user)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


# --------------------------------------------------------------------------- format
def test_login_issues_a_well_formed_access_token(signed_in, user):
    _, res = signed_in
    body = res.json()
    assert body["token_type"] == "Bearer" and body["expires_in"] == 600
    header, claims, _ = _parts(body["access_token"])
    kid, private = _private()
    assert header == {"alg": "EdDSA", "typ": "at+jwt", "kid": kid}
    assert kid == tokens.kid_for(private.public_key())
    assert set(claims) == CLAIMS
    assert claims["exp"] - claims["iat"] == 600 and claims["nbf"] == claims["iat"]
    row = UserSession.objects.get(user=user)
    assert claims["sub"] == str(user.pk) and claims["sid"] == str(row.pk)
    assert user.email not in json.dumps(claims) and "role" not in json.dumps(claims)


def test_mfa_required_login_issues_no_token(api_client, user):
    from .test_api_helpers import add_totp

    add_totp(user)
    res = login(api_client)
    assert res.json() == {"mfa_required": True, "methods": ["totp"]}
    assert settings.REFRESH_COOKIE_NAME not in res.cookies


def test_kid_is_the_rfc7638_thumbprint():
    _, private = _private()
    x = _b64(private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    expected = _b64(hashlib.sha256(json.dumps({"crv": "Ed25519", "kty": "OKP", "x": x}, separators=(",", ":"),
                                              sort_keys=True).encode()).digest())
    assert tokens.kid_for(private.public_key()) == expected


def test_token_never_outlives_the_session(user):
    from apps.accounts.services.sessions import issue_tokens
    from django.utils import timezone

    row = UserSession.objects.create(user=user, session_key_hash="a" * 64,
                                     expires_at=timezone.now() + timezone.timedelta(seconds=90))
    issued, _ = issue_tokens(row, generation=0)
    assert issued.expires_at <= row.expires_at and issued.expires_in <= 90


# --------------------------------------------------------------------------- session binding
def test_session_without_bearer_is_unauthenticated(signed_in):
    client, _ = signed_in
    client.credentials()  # drop the bearer, keep the cookies
    assert client.get(ME).status_code == 401


def test_bearer_without_session_is_refused(signed_in):
    _, res = signed_in
    fresh = APIClient()
    fresh.credentials(HTTP_AUTHORIZATION=f"Bearer {res.json()['access_token']}")
    r = fresh.get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_required"


def test_token_of_a_does_not_work_with_session_of_b(client_for):
    alice, bob = make_user(), make_user("bob@example.org")
    a_token = client_for(alice)._credentials["HTTP_AUTHORIZATION"].split()[1]
    r = _with(client_for, bob, a_token).get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_session_mismatch"
    assert AuditLog.objects.filter(action="auth.token.rejected", outcome="DENIED").exists()


def test_token_of_another_session_of_the_same_user_is_a_mismatch(client_for):
    alice = make_user()
    first = client_for(alice)._credentials["HTTP_AUTHORIZATION"].split()[1]
    r = _with(client_for, alice, first).get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_session_mismatch"


@pytest.mark.parametrize("header", ["Basic abc", "Bearer", "Bearer a b", "Token xyz", "Bearer \u00e9"])
def test_malformed_authorization_header_is_token_invalid(client_for, user, header):
    client = client_for(user)
    client.credentials(HTTP_AUTHORIZATION=header)
    r = client.get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_invalid"


# --------------------------------------------------------------------------- forgery
def _forgeries():
    now = int(time.time())
    kid, private = _private()
    other = Ed25519PrivateKey.generate()
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = private.public_key().public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)

    def hs256(signing_input):
        return hmac.new(pub_pem, signing_input, hashlib.sha256).digest()

    return {
        "alg_none": _raw({"alg": "none", "typ": "at+jwt", "kid": kid}, _claims()),
        "hs256_with_public_key": _raw({"alg": "HS256", "typ": "at+jwt", "kid": kid}, _claims(), hs256),
        "rs256_other_key": jwt.encode(_claims(), rsa_key, algorithm="RS256", headers={"typ": "at+jwt", "kid": kid}),
        "ed25519_other_key": _signed(_claims(), key=other),
        "expired": _signed(_claims(iat=now - 2000, nbf=now - 2000, exp=now - 1000)),
        "nbf_future": _signed(_claims(nbf=now + 3600)),
        "wrong_iss": _signed(_claims(iss="https://evil.example")),
        "wrong_aud": _signed(_claims(aud="other-api")),
        "missing_jti": _signed(_claims(jti=None)),
        "bad_jti": _signed(_claims(jti="not-hex")),
        "bad_sub": _signed(_claims(sub="not-a-uuid")),
        "unknown_kid": _signed(_claims(), headers={"kid": "unknown"}),
        "jku_header": _signed(_claims(), headers={"jku": "https://evil.example/jwks.json"}),
        "jwk_header": _signed(_claims(), headers={"jwk": {"kty": "OKP"}}),
        "wrong_typ": _signed(_claims(), headers={"typ": "JWT"}),
        "oversized": "a" * 5000,
        "garbage": "not.a.jwt",
    }


@pytest.mark.parametrize("name", [
    "alg_none", "hs256_with_public_key", "rs256_other_key", "ed25519_other_key", "expired", "nbf_future",
    "wrong_iss", "wrong_aud", "missing_jti", "bad_jti", "bad_sub", "unknown_kid", "jku_header", "jwk_header",
    "wrong_typ", "oversized", "garbage"])
def test_forged_or_invalid_tokens_are_rejected(client_for, user, name):
    token = _forgeries()[name]
    r = _with(client_for, user, token).get(ME)
    expected = "token_expired" if name == "expired" else "token_invalid"
    assert r.status_code == 401 and r.json()["error"]["code"] == expected


def test_payload_edited_after_signing_is_rejected(client_for, user):
    good = client_for(user)._credentials["HTTP_AUTHORIZATION"].split()[1]
    header, payload, sig = good.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["sub"] = str(uuid.uuid4())
    forged = f"{header}.{_b64(json.dumps(claims, separators=(',', ':')).encode())}.{sig}"
    r = _with(client_for, user, forged).get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_invalid"


def test_expiry_is_not_audited_but_invalid_is(client_for, user):
    _with(client_for, user, _forgeries()["expired"]).get(ME)
    assert not AuditLog.objects.filter(action="auth.token.rejected").exists()
    _with(client_for, user, _forgeries()["garbage"]).get(ME)
    assert AuditLog.objects.filter(action="auth.token.rejected", outcome="DENIED").count() == 1


def test_previous_public_key_still_verifies(settings, user):
    old = Ed25519PrivateKey.generate()
    old_pem = old.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    settings.JWT_PREVIOUS_PUBLIC_KEYS = old_pem
    kid = tokens.kid_for(old.public_key())
    token = jwt.encode(_claims(), old, algorithm="EdDSA", headers={"typ": "at+jwt", "kid": kid})
    assert tokens.decode_access_token(token)["iss"] == settings.JWT_ISSUER


# --------------------------------------------------------------------------- revocation
def test_logout_kills_access_and_refresh(signed_in):
    client, _ = signed_in
    assert client.get(ME).status_code == 200
    refresh = client.cookies[settings.REFRESH_COOKIE_NAME].value
    token = client._credentials["HTTP_AUTHORIZATION"]
    assert client.post(API + "logout/", {}, format="json").status_code == 204
    # same bearer, same cookies replayed by a thief
    thief = APIClient()
    thief.credentials(HTTP_AUTHORIZATION=token)
    assert thief.get(ME).status_code == 401
    thief.cookies[settings.REFRESH_COOKIE_NAME] = refresh
    assert thief.post(API + "refresh/", {}, format="json").status_code == 401
    assert UserSession.objects.get().revoke_reason == RevokeReason.LOGOUT


def test_revoked_family_denies_the_jti_even_with_a_live_session(client_for, user):
    from apps.accounts.services.sessions import revoke_sessions

    client = client_for(user)
    assert client.get(ME).status_code == 200
    jti = tokens.decode_access_token(client._credentials["HTTP_AUTHORIZATION"].split()[1])["jti"]
    row = UserSession.objects.get()
    revoke_sessions(UserSession.objects.filter(pk=row.pk), RevokeReason.ADMIN)
    assert tokens.jti_denied(jti)
    # undo the registry revocation but keep the deny-list: the token must still be refused
    UserSession.objects.filter(pk=row.pk).update(revoked_at=None)
    r = client.get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_revoked"


def test_password_reset_confirm_revokes_other_tokens_immediately(client_for, user):
    other = client_for(user)
    assert other.get(ME).status_code == 200
    mail.outbox.clear()
    anon = APIClient()
    assert request_reset(anon).status_code == 202
    assert confirm(anon, token_from_mail()).status_code == 200
    r = other.get(ME)
    assert r.status_code == 401
    assert UserSession.objects.get().revoke_reason == RevokeReason.PASSWORD


def test_password_change_revokes_only_other_sessions(client_for, user):
    a, b = client_for(user), client_for(user)
    r = a.post(API + "password/change/", {"current_password": PASSWORD, "new_password": NEW_PASSWORD}, format="json")
    assert r.status_code == 204
    assert a.get(ME).status_code == 200  # the changing session keeps its token
    assert b.get(ME).status_code == 401


def test_deny_jti_roundtrip():
    from django.utils import timezone

    jti = uuid.uuid4().hex
    assert not tokens.jti_denied(jti)
    tokens.deny_jti(jti, timezone.now() + timezone.timedelta(seconds=30))
    assert tokens.jti_denied(jti)


# --------------------------------------------------------------------------- cookie, CSRF
def test_refresh_cookie_attributes_on_login(signed_in):
    _, res = signed_in
    cookie = res.cookies[settings.REFRESH_COOKIE_NAME]
    assert settings.REFRESH_COOKIE_NAME == "__Host-refresh_token"
    assert cookie["secure"] and cookie["httponly"] and cookie["samesite"] == "Strict" and cookie["path"] == "/"
    assert not cookie["domain"] and not cookie["max-age"] and not cookie["expires"]
    assert "access_token" in res.json() and cookie.value not in res.content.decode()


def test_csrf_still_enforced_with_a_bearer(csrf_client, user):
    from apps.core.testing import login as test_login

    test_login(csrf_client, user)
    r = csrf_client.post(API + "logout/", {}, format="json")
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"


def test_session_list_never_exposes_token_material(client_for, user):
    client = client_for(user)
    text = client.get(API + "sessions/").content.decode()
    row = UserSession.objects.get()
    assert row.device_hash and row.device_hash not in text
    assert "token" not in text and "device_hash" not in text


# --------------------------------------------------------------------------- review fixes
def test_anonymous_garbage_bearers_write_at_most_one_audit_row():
    anon = APIClient()
    anon.credentials(HTTP_AUTHORIZATION="Bearer not.a.jwt")
    for _ in range(25):
        assert anon.get(ME).status_code == 401
    assert AuditLog.objects.filter(action="auth.token.rejected").count() <= 1


def test_logout_works_without_a_bearer_and_kills_the_refresh_token(signed_in):
    client, _ = signed_in
    refresh = client.cookies[settings.REFRESH_COOKIE_NAME].value
    client.credentials()  # no bearer at all
    assert client.post(API + "logout/", {}, format="json").status_code == 204
    assert UserSession.objects.get().revoke_reason == RevokeReason.LOGOUT
    again = APIClient()
    again.cookies[settings.REFRESH_COOKIE_NAME] = refresh
    assert again.post(API + "refresh/", {}, format="json").status_code == 401


def test_logout_without_a_bearer_still_needs_csrf(csrf_client, user):
    from apps.core.testing import login as test_login

    test_login(csrf_client, user)
    csrf_client.credentials()
    r = csrf_client.post(API + "logout/", {}, format="json")
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
    assert UserSession.objects.get().revoked_at is None


def test_deny_list_is_written_after_commit(settings, client_for, user, django_capture_on_commit_callbacks):
    from apps.accounts.services.sessions import revoke_sessions

    settings.JWT_DENY_AFTER_COMMIT = True
    client = client_for(user)
    jti = tokens.decode_access_token(client._credentials["HTTP_AUTHORIZATION"].split()[1])["jti"]
    with django_capture_on_commit_callbacks() as callbacks:
        revoke_sessions(UserSession.objects.all(), RevokeReason.ADMIN)
    assert not tokens.jti_denied(jti) and len(callbacks) == 1
    callbacks[0]()
    assert tokens.jti_denied(jti)


def test_deny_list_failure_is_logged_not_raised(monkeypatch):
    from django.core.cache import cache
    from django.utils import timezone

    def boom(*a, **k):
        raise ConnectionError("redis down")

    monkeypatch.setattr(cache, "set_many", boom)
    tokens.deny_many([(uuid.uuid4().hex, timezone.now() + timezone.timedelta(seconds=30))])  # must not raise
