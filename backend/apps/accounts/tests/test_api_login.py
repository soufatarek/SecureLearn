"""Login, lockout, CAPTCHA, CSRF, generic errors, pre-auth/MFA gating."""

import datetime
import http.client
import io
import json
import logging

import pytest
from django.core import mail
from django.core.cache import cache
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.models import User, UserSession, UserStatus
from apps.accounts.services import auth as auth_service
from apps.audit.models import AuditLog

from .test_api_helpers import API, PASSWORD, add_totp, adopt_token, clear_state, login, make_user, totp_code  # noqa: F401

pytestmark = pytest.mark.django_db


def test_login_success_starts_session_and_me_works(api_client):
    user = make_user()
    res = login(api_client)
    assert res.status_code == 200
    assert res.json()["token_type"] == "Bearer" and res.json()["access_token"]
    assert {k: v for k, v in res.json().items() if k not in ("access_token", "token_type", "expires_in")} == {
        "mfa_required": False, "mfa_enrolment_required": False}
    assert "sl_session" in res.cookies
    assert UserSession.objects.filter(user=user, revoked_at__isnull=True).count() == 1
    me = api_client.get(API + "me/")
    assert me.status_code == 200
    body = me.json()
    assert body["email"] == "alice@example.org"
    assert set(body) >= {"id", "email", "full_name", "mfa_enabled", "roles", "permissions"}
    assert "password" not in body
    user.refresh_from_db()
    assert user.last_login is not None
    assert AuditLog.objects.filter(action="auth.login", outcome="SUCCESS", actor_id=user.pk).exists()


def test_relogin_same_user_rotates_key_and_revokes_old_row(api_client):
    from apps.accounts.services.sessions import hash_session_key

    user = make_user()
    assert login(api_client).status_code == 200
    old_key = api_client.cookies["sl_session"].value
    old_row = UserSession.objects.get(user=user)
    assert login(api_client).status_code == 200  # still holding the first session: no 409
    new_key = api_client.cookies["sl_session"].value
    assert new_key != old_key
    old_row.refresh_from_db()
    assert old_row.revoked_at is not None
    new_row = UserSession.objects.get(user=user, revoked_at__isnull=True)
    assert new_row.id != old_row.id
    assert new_row.session_key_hash == hash_session_key(new_key)
    assert api_client.get(API + "me/").status_code == 200


def test_email_is_case_insensitive(api_client):
    make_user()
    assert login(api_client, email="ALICE@Example.ORG").status_code == 200


def test_unknown_email_and_wrong_password_are_indistinguishable(api_client):
    make_user()
    unknown = login(api_client, email="nobody@example.org", password="whatever-password-1")
    wrong = login(api_client, password="wrong-password-123")
    assert unknown.status_code == wrong.status_code == 400
    a, b = unknown.json()["error"], wrong.json()["error"]
    assert a["code"] == b["code"] == "invalid_credentials"
    assert a["message"] == b["message"]
    assert a.get("fields") == b.get("fields")


def test_non_active_and_unusable_password_users_get_the_same_error(api_client):
    make_user(email="susp@example.org", status=UserStatus.SUSPENDED)
    User.objects.create_user(email="nopw@example.org", full_name="No Pw")  # unusable password
    for email in ("susp@example.org", "nopw@example.org"):
        res = login(api_client, email=email)
        assert res.status_code == 400
        assert res.json()["error"]["code"] == "invalid_credentials"


def test_unknown_and_unusable_accounts_still_spend_a_password_hash(api_client, monkeypatch):
    make_user()
    User.objects.create_user(email="nopw@example.org", full_name="No Pw")
    calls = []
    monkeypatch.setattr(auth_service, "burn_password_check", lambda pw: calls.append(pw))
    login(api_client, email="nobody@example.org")
    login(api_client, email="nopw@example.org")
    assert len(calls) == 2  # timing parity with a real Argon2 verification


def test_failed_login_is_audited_without_the_email(api_client):
    make_user()
    login(api_client, password="wrong-password-123")
    row = AuditLog.objects.filter(action="auth.login", outcome="DENIED").first()
    assert row is not None
    assert "alice" not in str(row.__dict__)


def test_lockout_after_five_failures_blocks_even_the_right_password(api_client):
    user = make_user()
    for _ in range(5):
        assert login(api_client, password="wrong-password-123").status_code == 400
    user.refresh_from_db()
    assert user.failed_logins == 5
    assert user.locked_until and user.locked_until > timezone.now()
    res = login(api_client)  # correct password, still refused: the limiter (D30) answers 429 first
    assert res.status_code == 429
    assert res.json()["error"]["code"] == "rate_limited" and res["Retry-After"]
    assert UserSession.objects.filter(user=user).count() == 0
    assert AuditLog.objects.filter(action="auth.lockout").exists()


def test_attempts_while_locked_do_not_extend_the_lock(api_client):
    user = make_user()
    for _ in range(5):
        login(api_client, password="wrong-password-123")
    user.refresh_from_db()
    first = user.locked_until
    login(api_client, password="wrong-password-123")
    user.refresh_from_db()
    assert user.locked_until == first


def test_lock_expires_and_success_clears_counters(api_client):
    user = make_user()
    for _ in range(5):
        login(api_client, password="wrong-password-123")
    User.objects.filter(pk=user.pk).update(locked_until=timezone.now() - datetime.timedelta(seconds=1))
    cache.clear()  # the limiter window (D30) has ended as well
    assert login(api_client).status_code == 200
    user.refresh_from_db()
    assert user.failed_logins == 0 and user.locked_until is None


def test_four_failures_do_not_lock(api_client):
    user = make_user()
    for _ in range(4):
        login(api_client, password="wrong-password-123")
    assert login(api_client).status_code == 200
    user.refresh_from_db()
    assert user.failed_logins == 0


@pytest.fixture
def captcha(settings, monkeypatch):
    settings.TURNSTILE_SECRET_KEY = "test-secret"
    settings.TURNSTILE_ENABLED = True
    seen = []

    def fake(token, ip):
        seen.append(token)
        return token == "good-token"

    monkeypatch.setattr(auth_service, "verify_turnstile", fake)
    return seen


def test_captcha_required_after_three_failures(api_client, captcha):
    make_user()
    for i in range(3):
        res = login(api_client, password="wrong-password-123")
        assert res.status_code == 400
        # flagged as soon as the threshold is reached
        assert bool((res.json()["error"].get("fields") or {}).get("captcha_required")) == (i == 2)
    res = login(api_client)  # right password but no token
    assert res.status_code == 400
    assert res.json()["error"]["code"] == "captcha_required"
    res = login(api_client, turnstile_token="bad-token")
    assert res.json()["error"]["code"] == "captcha_required"
    assert login(api_client, turnstile_token="good-token").status_code == 200


def test_captcha_requirement_is_identical_for_unknown_emails(api_client, captcha):
    for _ in range(3):
        login(api_client, email="ghost@example.org", password="whatever-password-1")
    res = login(api_client, email="ghost@example.org", password="whatever-password-1")
    assert res.json()["error"]["code"] == "captcha_required"  # no existence oracle


def test_captcha_skipped_when_explicitly_disabled(api_client, settings):
    settings.TURNSTILE_SECRET_KEY = "secret"
    settings.TURNSTILE_DISABLED = True
    settings.TURNSTILE_ENABLED = False
    make_user()
    for _ in range(3):
        login(api_client, password="wrong-password-123")
    assert login(api_client).status_code == 200


def test_turnstile_failure_is_fail_closed(settings, monkeypatch):
    import urllib.error

    settings.TURNSTILE_SECRET_KEY = "s"
    settings.TURNSTILE_ENABLED = True

    def boom(*a, **k):
        raise urllib.error.URLError("down")

    monkeypatch.setattr(auth_service.urllib.request, "urlopen", boom)
    assert auth_service.verify_turnstile("tok", "1.2.3.4") is False
    assert auth_service.verify_turnstile("", "1.2.3.4") is False


# --------------------------------------------------------------------------- Turnstile verdict
@pytest.fixture
def turnstile_on(settings):
    settings.TURNSTILE_SECRET_KEY = "s"
    settings.TURNSTILE_ENABLED = True
    settings.TURNSTILE_EXPECTED_HOSTNAMES = ["lms.example.org"]
    return settings


def _siteverify_replies(monkeypatch, body):
    monkeypatch.setattr(auth_service.urllib.request, "urlopen",
                        lambda *a, **k: io.BytesIO(json.dumps(body).encode("utf-8")))


@pytest.mark.parametrize("reply, accepted", [
    ({"success": True, "hostname": "lms.example.org"}, True),
    ({"success": False, "hostname": "lms.example.org"}, False),
    ({"success": "true", "hostname": "lms.example.org"}, False),  # truthy is not True
    ({"success": 1, "hostname": "lms.example.org"}, False),
    ({"success": True, "hostname": "example.com"}, False),  # what Cloudflare's test secret returns
    ({"success": True, "hostname": "evil.example.net"}, False),
    ({"success": True, "hostname": None}, False),
    ({"success": True}, False),
    ([], False),  # malformed replies fail closed instead of raising
    ("success", False),
])
def test_turnstile_needs_success_true_and_an_expected_hostname(turnstile_on, monkeypatch, reply, accepted):
    _siteverify_replies(monkeypatch, reply)
    assert auth_service.verify_turnstile("tok", "1.2.3.4") is accepted


def test_turnstile_fails_closed_without_expected_hostnames(turnstile_on, monkeypatch):
    turnstile_on.TURNSTILE_EXPECTED_HOSTNAMES = []
    _siteverify_replies(monkeypatch, {"success": True, "hostname": "lms.example.org"})
    assert auth_service.verify_turnstile("tok", "1.2.3.4") is False


def test_turnstile_http_protocol_error_fails_closed_and_is_logged(turnstile_on, monkeypatch, caplog):
    def broken(*a, **k):
        raise http.client.IncompleteRead(b"")

    monkeypatch.setattr(auth_service.urllib.request, "urlopen", broken)
    with caplog.at_level(logging.WARNING, logger="securelearn.security"):
        assert auth_service.verify_turnstile("tok", "1.2.3.4") is False
    assert any(getattr(r, "event", None) == "turnstile.unavailable" for r in caplog.records)


# --------------------------------------------------------------------------- look-alike e-mails
# Each variant passes EmailField and survives str.lower(), but PostgreSQL UPPER() folds it onto the
# real address: U+017F (long s) -> S, U+0131 (dotless i) -> I.
LOOKALIKES = [
    ("student@example.org", "\u017ftudent@example.org"),
    ("info@example.org", "\u0131nfo@example.org"),
    ("sam@example.site", "sam@example.\u017fite"),
]


@pytest.mark.parametrize("real, variant", LOOKALIKES)
def test_lookalike_email_never_reaches_the_account(api_client, real, variant):
    user = make_user(email=real)
    res = login(api_client, email=variant)  # correct password
    assert res.status_code == 400
    assert res.json()["error"]["code"] == "invalid_credentials"
    assert not UserSession.objects.filter(user=user).exists()
    for _ in range(5):
        login(api_client, email=variant, password="wrong-password-123")
    user.refresh_from_db()
    assert user.failed_logins == 0 and user.locked_until is None  # cannot be used to lock the victim
    # Only the variant's own pair/account keys are exhausted; the real owner is not collateral damage.
    assert login(api_client, email=real).status_code == 200


@pytest.mark.parametrize("real, variant", LOOKALIKES)
def test_lookalike_email_cannot_dodge_the_captcha(api_client, captcha, real, variant):
    user = make_user(email=real)
    for _ in range(3):
        login(api_client, email=real, password="wrong-password-123")
    assert login(api_client, email=real).json()["error"]["code"] == "captcha_required"
    res = login(api_client, email=variant)  # correct password, fresh counter, no token
    assert res.status_code == 400
    assert res.json()["error"]["code"] == "invalid_credentials"
    assert not UserSession.objects.filter(user=user).exists()


def test_lookalike_of_a_real_account_looks_like_any_unknown_email(api_client, captcha, monkeypatch):
    make_user(email="student@example.org")
    for _ in range(3):
        login(api_client, email="student@example.org", password="wrong-password-123")
    burned = []
    monkeypatch.setattr(auth_service, "burn_password_check", lambda pw: burned.append(pw))
    known = login(api_client, email="\u017ftudent@example.org", password="wrong-password-123")
    unknown = login(api_client, email="\u017fomebody@example.org", password="wrong-password-123")
    assert known.status_code == unknown.status_code == 400
    a, b = known.json()["error"], unknown.json()["error"]
    assert (a["code"], a["message"], a.get("fields")) == (b["code"], b["message"], b.get("fields"))
    assert len(burned) == 2  # same Argon2 cost, so no timing oracle either


def test_login_requires_csrf_token(csrf_client):
    make_user()
    res = login(csrf_client)
    assert res.status_code == 403
    token = csrf_client.get("/api/v1/csrf/").json()["csrfToken"]
    ok = csrf_client.post(API + "login/", {"email": "alice@example.org", "password": PASSWORD}, format="json",
                          HTTP_X_CSRFTOKEN=token)
    assert ok.status_code == 200


def test_validation_errors_and_unknown_fields(api_client):
    assert login(api_client, email="not-an-email").status_code == 400
    assert api_client.post(API + "login/", {"email": "a@example.org"}, format="json").status_code == 400
    assert login(api_client, password="x" * 300).status_code == 400
    res = api_client.post(API + "login/", {"email": "a@example.org", "password": "x", "is_staff": True},
                          format="json")
    assert res.status_code == 400
    assert api_client.post(API + "login/", "garbage", content_type="text/plain").status_code in (400, 415)


def test_each_login_gets_a_new_session_id(api_client):
    make_user()
    session = api_client.session
    session["probe"] = 1
    session.save()
    before = api_client.cookies["sl_session"].value
    login(api_client)
    after = api_client.cookies["sl_session"].value
    assert before != after
    second = APIClient()
    login(second)
    assert second.cookies["sl_session"].value != after


def test_new_device_email_only_for_unseen_ip(api_client):
    make_user()
    login(api_client)
    assert [m.subject for m in mail.outbox if "New sign-in" in m.subject]
    mail.outbox.clear()
    other = APIClient()
    login(other)  # same IP as before: no notice
    assert not mail.outbox
    third = APIClient()
    third.post(API + "login/", {"email": "alice@example.org", "password": PASSWORD}, format="json",
               REMOTE_ADDR="203.0.113.9")
    assert [m for m in mail.outbox if "New sign-in" in m.subject]
    for m in mail.outbox:  # never a code or secret in a notice
        assert PASSWORD not in m.body


def test_user_with_totp_gets_no_session_until_second_factor(api_client):
    user = make_user()
    secret = add_totp(user)
    res = login(api_client)
    assert res.json() == {"mfa_required": True, "methods": ["totp"]}
    assert api_client.get(API + "me/").status_code == 401  # password alone is not a session
    assert UserSession.objects.filter(user=user).count() == 0
    ok = adopt_token(api_client, api_client.post(API + "login/mfa/totp/", {"code": totp_code(secret)}, format="json"))
    assert ok.status_code == 200
    assert api_client.get(API + "me/").status_code == 200
    assert AuditLog.objects.filter(action="auth.mfa", outcome="SUCCESS").exists()


def test_staff_without_factor_gets_enrolment_flag(api_client, world, settings):
    settings.MFA_REQUIRED_FOR_STAFF = True
    world.registrar.set_password(PASSWORD)
    world.registrar.save()
    res = login(api_client, email=world.registrar.email)
    assert res.status_code == 200
    assert res.json()["mfa_required"] is False and res.json()["mfa_enrolment_required"] is True
    # enrolment-only session (SPEC 8.1): the enrolment endpoints work, every other endpoint
    # (SELF ones included) answers mfa_required; see test_api_mfa_gate.py for the full matrix
    assert api_client.get(API + "mfa/factors/").status_code == 200
    assert api_client.get(API + "me/").json()["mfa_enrolment_required"] is True
    res = api_client.get(API + "me/profile/")
    assert res.status_code == 403 and res.json()["error"]["code"] == "mfa_required"


def test_staff_with_factor_must_complete_mfa(api_client, world):
    world.registrar.set_password(PASSWORD)
    world.registrar.save()
    secret = add_totp(world.registrar)
    assert login(api_client, email=world.registrar.email).json()["mfa_required"] is True
    assert api_client.get(API + "me/").status_code == 401
    assert api_client.post(API + "login/mfa/totp/", {"code": totp_code(secret)}, format="json").status_code == 200


def test_logout_revokes_session_and_blocks_reuse(api_client):
    user = make_user()
    login(api_client)
    cookie = api_client.cookies["sl_session"].value
    assert api_client.post(API + "logout/", {}, format="json").status_code == 204
    assert not UserSession.objects.filter(user=user, revoked_at__isnull=True).exists()
    assert api_client.get(API + "me/").status_code == 401
    replay = APIClient()
    replay.cookies["sl_session"] = cookie
    assert replay.get(API + "me/").status_code == 401
    assert AuditLog.objects.filter(action="auth.logout", actor_id=user.pk).exists()


def test_anonymous_gets_401_on_self_endpoints(api_client):
    for method, path in [("get", "me/"), ("get", "me/profile/"), ("get", "sessions/"), ("get", "mfa/factors/"),
                         ("post", "logout/"), ("post", "password/change/"), ("post", "sessions/revoke-others/"),
                         ("post", "mfa/totp/setup/"), ("post", "mfa/totp/confirm/")]:
        res = getattr(api_client, method)(API + path)
        assert res.status_code == 401, path


def test_login_endpoints_are_throttled(api_client, monkeypatch):
    from apps.accounts import views
    from apps.accounts.throttles import AuthRateThrottle

    monkeypatch.setattr(AuthRateThrottle, "THROTTLE_RATES", {"auth": "3/min"})
    monkeypatch.setattr(views.LoginView, "throttle_classes", [AuthRateThrottle])
    codes = [login(api_client, email="nobody@example.org", password="whatever-password-1").status_code
             for _ in range(5)]
    assert codes[:3] == [400, 400, 400]
    assert codes[3:] == [429, 429]


def test_enabled_without_disable_flag_requires_captcha_from_third_failure(api_client, settings, monkeypatch):
    settings.TURNSTILE_SECRET_KEY = "secret"
    settings.TURNSTILE_DISABLED = False
    settings.TURNSTILE_ENABLED = True
    monkeypatch.setattr(auth_service, "verify_turnstile", lambda token, ip: token == "ok")
    make_user()
    for _ in range(3):
        login(api_client, password="wrong-password-123")
    assert login(api_client).json()["error"]["code"] == "captcha_required"
    assert login(api_client, turnstile_token="ok").status_code == 200


def test_empty_secret_alone_does_not_decide_enablement(api_client, settings):
    settings.TURNSTILE_SECRET_KEY = None
    settings.TURNSTILE_ENABLED = True  # the setting is the single source of truth
    assert auth_service.captcha_enabled() is True


def test_register_failure_is_atomic_across_stale_instances():
    make_user()
    u1, u2 = User.objects.get(email="alice@example.org"), User.objects.get(email="alice@example.org")
    auth_service.register_failure(u1, u1.email)
    auth_service.register_failure(u2, u2.email)
    assert User.objects.get(pk=u1.pk).failed_logins == 2


def test_stale_instance_cannot_clear_a_fresh_lock():
    make_user()
    u1, u2 = User.objects.get(email="alice@example.org"), User.objects.get(email="alice@example.org")
    for _ in range(4):
        auth_service.register_failure(u1, u1.email)
    assert not auth_service.is_locked(User.objects.get(pk=u1.pk))
    auth_service.register_failure(u1, u1.email)  # fifth failure locks
    assert auth_service.is_locked(User.objects.get(pk=u1.pk))
    auth_service.register_failure(u2, u2.email)  # u2 was loaded before the lock
    fresh = User.objects.get(pk=u1.pk)
    assert auth_service.is_locked(fresh) and fresh.failed_logins >= 5


# --------------------------------------------------------------------------- concurrency: no row lock on login
# SQLite ignores FOR UPDATE, so these tests spy on the ORM call and simulate the interleaving.
@pytest.fixture
def sfu_spy(monkeypatch):
    from django.db.models.query import QuerySet

    real = QuerySet.select_for_update
    models = []

    def spy(self, *args, **kwargs):
        models.append(self.model)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(QuerySet, "select_for_update", spy)
    return models


def test_login_takes_no_user_row_lock(api_client, sfu_spy):
    """A lock held across Argon2 would queue parallel logins for an existing e-mail (T, 2T, 3T;
    unknown e-mails always answer at T) and let one address tie up every worker."""
    make_user()
    login(api_client, password="wrong-password-123")
    assert login(api_client).status_code == 200
    assert User not in sfu_spy


def _lock_lands_during_hash(monkeypatch, user):
    """Simulate a parallel request's fifth failure committing while this request is inside Argon2."""
    real = User.check_password
    until = timezone.now() + datetime.timedelta(minutes=15)

    def racing(self, raw):
        User.objects.filter(pk=user.pk).update(failed_logins=5, locked_until=until)
        return real(self, raw)

    monkeypatch.setattr(User, "check_password", racing)
    return until


@pytest.mark.parametrize("password", [PASSWORD, "wrong-password-123"])
def test_lock_set_during_the_hash_is_honoured(api_client, monkeypatch, password):
    user = make_user()
    until = _lock_lands_during_hash(monkeypatch, user)
    res = login(api_client, password=password)
    unknown = login(api_client, email="nobody@example.org", password="whatever-password-1")
    assert res.status_code == unknown.status_code == 400
    a, b = res.json()["error"], unknown.json()["error"]
    assert (a["code"], a["message"], a.get("fields")) == (b["code"], b["message"], b.get("fields"))
    assert not UserSession.objects.filter(user=user).exists()  # right password, but the lock won
    user.refresh_from_db()
    assert user.failed_logins == 5 and user.locked_until == until  # seen as locked: not counted, not extended
    assert not AuditLog.objects.filter(action="auth.lockout").exists()  # the other request owns that event
