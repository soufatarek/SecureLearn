"""WP1 conformance (SRS M06-06, M01-05, M05-04, M08-02): timeouts, Argon2id cost, Referrer-Policy,
CSRF and the exponential-backoff attempt limiter."""

import importlib
import time

import pytest
from django.contrib.auth.hashers import Argon2PasswordHasher
from django.core.cache import cache
from rest_framework.test import APIClient

from apps.accounts.hashers import SecureLearnArgon2PasswordHasher
from apps.accounts.models import User
from apps.accounts.services import attempts
from apps.accounts.services.sessions import SESSION_AUTH_AT_KEY

from .test_api_helpers import API, PASSWORD, add_totp, login, make_user, totp_code

pytestmark = pytest.mark.django_db

RESET = API + "password/reset/"


@pytest.fixture
def clock(monkeypatch):
    """A controllable time.time(): the limiter and the locmem cache TTLs both follow it."""

    class Clock:
        now = time.time()

        def advance(self, seconds):
            self.now += seconds

    c = Clock()
    monkeypatch.setattr(time, "time", lambda: c.now)
    return c


@pytest.fixture
def backoff_on(settings):
    settings.LOGIN_BACKOFF_BASE_SECONDS = 1  # the test settings switch it off


def _shape(response) -> tuple:
    """Everything an observer sees except per-request ids."""
    body = response.json()["error"]
    return (response.status_code, body["code"], body["message"], body.get("fields"),
            sorted(h for h in response.headers.keys()))


# --------------------------------------------------------------------------- Argon2id (D28)
def test_hasher_params():
    params = SecureLearnArgon2PasswordHasher().params()
    assert (params.time_cost, params.memory_cost, params.parallelism) == (3, 65536, 4)
    base = importlib.import_module("config.settings.base")
    assert base.PASSWORD_HASHERS[0] == "apps.accounts.hashers.SecureLearnArgon2PasswordHasher"
    assert "django.contrib.auth.hashers.Argon2PasswordHasher" not in base.PASSWORD_HASHERS
    assert SecureLearnArgon2PasswordHasher.algorithm == "argon2"


def test_rehash_on_login(api_client, settings):
    settings.PASSWORD_HASHERS = ["apps.accounts.hashers.SecureLearnArgon2PasswordHasher"]
    user = make_user()
    old = Argon2PasswordHasher().encode(PASSWORD, "fixedsaltfixedsalt")  # Django default: m=100 MiB, t=2
    assert "t=2" in old
    User.objects.filter(pk=user.pk).update(password=old)
    assert login(api_client).status_code == 200
    user.refresh_from_db()
    assert "t=3" in user.password and "m=65536" in user.password and "p=4" in user.password
    assert user.check_password(PASSWORD)


# --------------------------------------------------------------------------- timeouts (D29)
def test_timeouts(world, client_for, settings):
    assert settings.SESSION_COOKIE_AGE == 15 * 60
    assert settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS == 8 * 60 * 60
    client = client_for(world.student)
    assert client.get(API + "me/").status_code == 200
    session = client.session
    session[SESSION_AUTH_AT_KEY] = time.time() - (8 * 60 * 60 + 1)
    session.save()
    assert client.get(API + "me/").status_code == 401


# --------------------------------------------------------------------------- Referrer-Policy / CSRF (D27)
def test_referrer_policy_header(api_client):
    assert api_client.get("/api/v1/health/")["Referrer-Policy"] == "no-referrer"


def _csrf_post(csrf_client, **extra):
    token = csrf_client.get("/api/v1/csrf/", secure=True).json()["csrfToken"]
    return csrf_client.post(RESET, {"email": "nobody@example.org"}, format="json", secure=True,
                            HTTP_X_CSRFTOKEN=token, **extra)


def test_csrf_origin_present_no_referer_passes(csrf_client):
    r = _csrf_post(csrf_client, HTTP_ORIGIN="https://testserver")  # the request's own origin, no Referer
    assert r.status_code == 202


def test_csrf_origin_null_rejected(csrf_client):
    r = _csrf_post(csrf_client, HTTP_ORIGIN="null")
    # DRF's CSRF enforcement (StrictSessionAuthentication) answers with the generic permission code;
    # "csrf_failed" is the code of Django's middleware failure view (non-DRF paths).
    assert r.status_code == 403 and r.json()["error"]["code"] in {"csrf_failed", "permission_denied"}


# --------------------------------------------------------------------------- limiter unit (D30)
def test_backoff_schedule(settings, clock):
    settings.LOGIN_BACKOFF_BASE_SECONDS = 1
    keys = [attempts.AttemptKey("login", "account", "a@example.org", 5)]
    assert attempts.retry_after(keys) is None
    attempts.register_failure(keys)
    assert attempts.retry_after(keys) is None  # first failure: no wait
    waits = []
    for _ in range(3):  # 2nd, 3rd, 4th failure
        attempts.register_failure(keys)
        waits.append(attempts.retry_after(keys))
    assert waits == [2, 4, 8]
    clock.advance(9)
    assert attempts.retry_after(keys) is None
    attempts.register_failure(keys)  # 5th: blocked until the window ends
    assert 880 <= attempts.retry_after(keys) <= settings.LOGIN_LOCKOUT_WINDOW_SECONDS
    attempts.reset(keys)
    assert attempts.retry_after(keys) is None


def test_limiter_keys_are_hashed():
    key = attempts.AttemptKey("login", "account", "secret.person@example.org", 5)
    attempts.register_failure([key])
    assert not any("secret.person" in str(k) for k in cache._cache), "raw e-mail leaked into a cache key"


# --------------------------------------------------------------------------- login backoff (D30)
@pytest.mark.parametrize("email, known", [("alice@example.org", True), ("ghost@example.org", False)])
def test_login_backoff(api_client, backoff_on, clock, email, known):
    if known:
        make_user(email=email)
    for _ in range(2):
        assert login(api_client, email=email, password="wrong-password-123").status_code == 400
        clock.advance(0.01)
    third = login(api_client, email=email, password="wrong-password-123")
    assert third.status_code == 429 and third.json()["error"]["code"] == "rate_limited"
    assert int(third["Retry-After"]) >= 1
    # Even the correct password is refused while the backoff runs.
    assert login(api_client, email=email).status_code == 429


def test_backoff_is_identical_for_known_and_unknown_email(backoff_on, clock):
    make_user(email="alice@example.org")
    shapes = []
    for email in ("alice@example.org", "ghost@example.org"):
        cache.clear()
        client = APIClient()
        for _ in range(2):
            login(client, email=email, password="wrong-password-123")
        shapes.append(_shape(login(client, email=email, password="wrong-password-123")))
    assert shapes[0] == shapes[1]


def test_five_failures_block_for_the_rest_of_the_window(api_client, backoff_on, clock, settings):
    for _ in range(5):
        assert login(api_client, email="ghost@example.org", password="wrong-password-123").status_code == 400
        clock.advance(30)  # long enough to clear each backoff step
    window = settings.LOGIN_LOCKOUT_WINDOW_SECONDS
    r = login(api_client, email="ghost@example.org", password="wrong-password-123")
    assert r.status_code == 429
    assert 1 <= int(r["Retry-After"]) <= window
    clock.advance(window - 300)
    assert login(api_client, email="ghost@example.org", password="wrong-password-123").status_code == 429
    clock.advance(window)  # window over: counters expired
    assert login(api_client, email="ghost@example.org", password="wrong-password-123").status_code == 400


def test_blocked_login_is_audited(api_client, backoff_on, clock):
    from apps.audit.models import AuditLog

    for _ in range(2):
        login(api_client, email="ghost@example.org", password="wrong-password-123")
    assert login(api_client, email="ghost@example.org", password="x").status_code == 429
    assert AuditLog.objects.filter(action="auth.backoff", outcome="DENIED").exists()


def test_ip_threshold(api_client, settings):
    settings.LOGIN_IP_FAILURE_THRESHOLD = 5  # prod default is 50; lowered to keep the test short
    for i in range(5):
        assert login(api_client, email=f"ghost{i}@example.org", password="wrong-password-123").status_code == 400
    r = login(api_client, email="ghost5@example.org", password="wrong-password-123")
    assert r.status_code == 429 and int(r["Retry-After"]) >= 1


def test_success_does_not_reset_ip(api_client, settings):
    settings.LOGIN_IP_FAILURE_THRESHOLD = 5
    make_user(email="alice@example.org")
    for i in range(4):
        assert login(api_client, email=f"ghost{i}@example.org", password="wrong-password-123").status_code == 400
    assert login(api_client, email="alice@example.org").status_code == 200  # attacker holds one valid account
    assert login(api_client, email="ghost9@example.org", password="wrong-password-123").status_code == 400  # 5th
    assert login(api_client, email="ghost10@example.org", password="wrong-password-123").status_code == 429


def test_success_resets_the_account_key(api_client, backoff_on, clock):
    make_user(email="alice@example.org")
    login(api_client, email="alice@example.org", password="wrong-password-123")
    clock.advance(0.01)
    assert login(api_client, email="alice@example.org").status_code == 200
    # one failure on record now would be the first again: no wait
    assert login(api_client, email="alice@example.org", password="wrong-password-123").status_code == 400


# --------------------------------------------------------------------------- reset limits (D30)
@pytest.mark.parametrize("email", ["alice@example.org", "ghost@example.org"])
def test_reset_request_limit(api_client, email):
    make_user(email="alice@example.org")
    for _ in range(5):
        assert api_client.post(RESET, {"email": email}, format="json").status_code == 202
    r = api_client.post(RESET, {"email": email}, format="json")
    assert r.status_code == 429 and int(r["Retry-After"]) >= 1


def test_reset_limit_is_identical_for_known_and_unknown(settings):
    make_user(email="alice@example.org")
    shapes = []
    for email in ("alice@example.org", "ghost@example.org"):
        cache.clear()
        client = APIClient()
        for _ in range(5):
            client.post(RESET, {"email": email}, format="json")
        shapes.append(_shape(client.post(RESET, {"email": email}, format="json")))
    assert shapes[0] == shapes[1]


def test_reset_confirm_failures_are_limited_per_ip(api_client):
    url = API + "password/reset/confirm/"
    for _ in range(5):
        assert api_client.post(url, {"token": "bogus-token", "new_password": "An0ther-Long-Passphrase-42"},
                               format="json").status_code == 400
    r = api_client.post(url, {"token": "bogus-token", "new_password": "An0ther-Long-Passphrase-42"}, format="json")
    assert r.status_code == 429


def test_no_sleep_on_the_request_path():
    import inspect

    source = inspect.getsource(attempts)
    assert "time.sleep" not in source and "import sleep" not in source


# --------------------------------------------------------------------------- D30 amendment: pair key, IP-only key
def _login_from(ip, email, password="wrong-password-123"):
    return APIClient().post(API + "login/", {"email": email, "password": password}, format="json",
                            REMOTE_ADDR=ip)


def test_ip_only_threshold_defaults_to_50_and_is_threshold_only():
    base = importlib.import_module("config.settings.base")
    assert base.LOGIN_IP_FAILURE_THRESHOLD == 50 and base.RESET_IP_REQUESTS_PER_WINDOW == 50
    assert attempts.AttemptKey("login", "ip", "1.2.3.4", 50, backoff=False).backoff is False


def test_nat_neighbours_are_not_locked_out_by_one_attackers_failures():
    make_user(email="alice@example.org")
    for _ in range(5):  # an attacker behind the same NAT hammers one account
        _login_from("10.0.0.7", "victim@example.org")
    assert _login_from("10.0.0.7", "victim@example.org").status_code == 429
    # a different account from the same address is untouched, and succeeds
    assert _login_from("10.0.0.7", "alice@example.org", PASSWORD).status_code == 200


def test_pair_key_is_per_ip_and_account(backoff_on, clock):
    make_user(email="alice@example.org")
    for _ in range(2):
        _login_from("10.0.0.7", "alice@example.org")
        clock.advance(0.01)
    assert _login_from("10.0.0.7", "alice@example.org").status_code == 429  # backoff on the pair
    # the account key shares the backoff, so another address is held back too (account-wide limit)...
    assert _login_from("10.0.0.8", "alice@example.org").status_code == 429
    # ...but a different account from the first address is not
    assert _login_from("10.0.0.7", "bob@example.org").status_code == 400


def test_ip_only_key_has_no_backoff(backoff_on, clock):
    for i in range(4):  # different accounts: pair and account keys see one failure each
        assert _login_from("10.0.0.7", f"u{i}@example.org").status_code == 400
        clock.advance(0.01)


def test_reset_pair_and_ip_limits():
    make_user(email="alice@example.org")
    for i in range(8):  # distinct addresses from one IP stay below the 50 IP-only limit
        assert APIClient().post(RESET, {"email": f"u{i}@example.org"}, format="json").status_code == 202


def test_reset_ip_only_limit_applies(settings):
    settings.RESET_IP_REQUESTS_PER_WINDOW = 3
    for i in range(3):
        assert APIClient().post(RESET, {"email": f"u{i}@example.org"}, format="json").status_code == 202
    assert APIClient().post(RESET, {"email": "u9@example.org"}, format="json").status_code == 429


# --------------------------------------------------------------------------- IP normalisation (M1)
def test_network_prefix_helper():
    from apps.core.net import network_prefix

    assert network_prefix("10.1.2.3") == "10.1.2.3"
    assert network_prefix("::ffff:10.1.2.3") == "10.1.2.3"
    assert network_prefix("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::"
    assert network_prefix("2001:db8:1:2:ffff::1") == "2001:db8:1:2::"
    assert network_prefix("10.1.2.3", ipv4_prefix=24) == "10.1.2.0"
    assert network_prefix("2001:db8:1:2:3::1", ipv6_prefix=56) == "2001:db8:1::"
    assert network_prefix(None) is None and network_prefix("not-an-ip") is None


def test_ipv6_rotation_inside_a_slash_64_shares_one_ip_counter(settings):
    settings.LOGIN_IP_FAILURE_THRESHOLD = 5
    for i in range(5):
        assert _login_from(f"2001:db8:1:2::{i + 1:x}", f"ghost{i}@example.org").status_code == 400
    assert _login_from("2001:db8:1:2:aaaa::9", "ghost9@example.org").status_code == 429
    assert _login_from("2001:db8:1:3::1", "ghost9@example.org").status_code == 400  # another /64


def test_missing_client_ip_skips_ip_keys_and_logs(api_client, caplog):
    import logging

    caplog.set_level(logging.ERROR, logger="securelearn.security")
    make_user(email="alice@example.org")
    res = api_client.post(API + "login/", {"email": "alice@example.org", "password": PASSWORD}, format="json",
                          REMOTE_ADDR="")
    assert res.status_code == 200
    assert any("client IP unavailable" in r.getMessage() for r in caplog.records)
    assert not any(k for k in cache._cache if ":ip:" in str(k))


# --------------------------------------------------------------------------- atomic reservation (L2)
def test_reserve_counts_before_deciding_and_undoes_a_refusal(settings):
    key = attempts.AttemptKey("login", "account", "a@example.org", 3, backoff=False)
    assert [attempts.reserve([key]) for _ in range(3)] == [None, None, None]
    assert attempts.reserve([key]) >= 1  # the 4th is refused...
    assert attempts.reserve([key]) >= 1  # ...and refusals do not inflate the count
    assert _count(key) == 3


def test_release_undoes_one_reservation_without_clearing():
    key = attempts.AttemptKey("login", "ip", "1.2.3.4", 5, backoff=False)
    attempts.reserve([key])
    attempts.reserve([key])
    attempts.release([key])  # one of the two was not a failure after all
    attempts.reserve([key])  # counted: 2
    assert [attempts.reserve([key]) for _ in range(3)] == [None, None, None]  # 3, 4, 5
    assert attempts.reserve([key]) is not None  # the 6th is refused


# --------------------------------------------------------------------------- MFA-step limiter (M2)
MFA = API + "login/mfa/"


def _mfa_user():
    user = make_user(email="alice@example.org")
    secret = add_totp(user)
    return user, secret


def _keys(email="alice@example.org", ip="127.0.0.1"):
    return (attempts.AttemptKey("login", "account", email, 5),
            attempts.AttemptKey("login", "ip_account", f"{ip}|{email}", 5),
            attempts.AttemptKey("login", "ip", ip, 50, backoff=False))


def _count(key):
    import hashlib

    return int(cache.get(f"att:{key.scope}:{key.kind}:{hashlib.sha256(key.value.encode()).hexdigest()}:n") or 0)


def test_totp_failures_count_on_all_three_keys(api_client):
    _mfa_user()
    login(api_client)  # password stage passes and is released: nothing counted yet
    assert [_count(k) for k in _keys()] == [0, 0, 0]
    for _ in range(2):
        assert api_client.post(MFA + "totp/", {"code": "000000"}, format="json").status_code == 400
    assert [_count(k) for k in _keys()] == [2, 2, 2]


def test_blocked_totp_returns_429_before_the_serializer(api_client, backoff_on, clock):
    _mfa_user()
    login(api_client)
    for _ in range(2):
        api_client.post(MFA + "totp/", {"code": "000000"}, format="json")
        clock.advance(0.01)
    r = api_client.post(MFA + "totp/", {}, format="json")  # malformed: would be 400 if the serializer ran
    assert r.status_code == 429 and int(r["Retry-After"]) >= 1


def test_blocked_webauthn_options_and_verify_return_429(api_client, backoff_on, clock):
    _mfa_user()
    login(api_client)
    for _ in range(2):
        api_client.post(MFA + "totp/", {"code": "000000"}, format="json")
        clock.advance(0.01)
    options = api_client.post(MFA + "webauthn/options/", {}, format="json")
    verify = api_client.post(MFA + "webauthn/verify/", {}, format="json")  # malformed on purpose
    assert options.status_code == 429 and verify.status_code == 429


def test_malformed_totp_body_is_not_counted(api_client):
    _mfa_user()
    login(api_client)
    assert api_client.post(MFA + "totp/", {}, format="json").status_code == 400
    assert [_count(k) for k in _keys()] == [0, 0, 0]


def test_mfa_success_resets_only_the_account_and_pair_keys(api_client):
    _, secret = _mfa_user()
    login(api_client)
    api_client.post(MFA + "totp/", {"code": "000000"}, format="json")
    assert [_count(k) for k in _keys()] == [1, 1, 1]
    r = api_client.post(MFA + "totp/", {"code": totp_code(secret)}, format="json")
    assert r.status_code == 200
    account, pair, ip = _keys()
    assert _count(account) == 0 and _count(pair) == 0
    assert _count(ip) == 1  # the earlier failure stays on the IP-only key; the success is released
