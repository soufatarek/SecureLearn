"""WP3 refresh rotation, reuse detection, family binding, device drift and the refresh limiter (D32, D33)."""

import pytest
from django.conf import settings
from rest_framework.test import APIClient

from apps.accounts.models import RefreshToken, RevokeReason, UserSession
from apps.accounts.services import device
from apps.audit.models import AuditLog

from .test_api_helpers import API, clear_state, login, make_user  # noqa: F401

pytestmark = pytest.mark.django_db

REFRESH = API + "refresh/"
ME = API + "me/"
COOKIE = settings.REFRESH_COOKIE_NAME
CHROME_120 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
CHROME_121 = CHROME_120.replace("Chrome/120", "Chrome/121")
FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; rv:121.0) Gecko/20100101 Firefox/121.0"


def age_rotations(seconds=31):
    """Make every rotated token look ``seconds`` old (outside the reuse grace window by default)."""
    from django.utils import timezone

    RefreshToken.objects.filter(used_at__isnull=False).update(used_at=timezone.now() - timezone.timedelta(seconds=seconds))


def refresh(client, **extra):
    return client.post(REFRESH, {}, format="json", **extra)


def _signed_in(**defaults):
    client = APIClient()
    client.defaults.update(defaults)
    make_user()
    res = login(client)
    assert res.status_code == 200
    return client


@pytest.fixture
def client(db):
    return _signed_in()


# --------------------------------------------------------------------------- rotation
def test_refresh_rotates_and_returns_a_new_access_token(client):
    old_cookie = client.cookies[COOKIE].value
    old_access = client._credentials["HTTP_AUTHORIZATION"]
    res = refresh(client)
    assert res.status_code == 200
    body = res.json()
    assert body["token_type"] == "Bearer" and body["expires_in"] == 600 and body["access_token"]
    assert f"Bearer {body['access_token']}" != old_access
    new_cookie = res.cookies[COOKIE]
    assert new_cookie.value != old_cookie and new_cookie["httponly"] and new_cookie["samesite"] == "Strict"
    rows = RefreshToken.objects.order_by("generation")
    assert [r.generation for r in rows] == [0, 1]
    assert rows[0].used_at is not None and rows[1].used_at is None
    assert UserSession.objects.get().last_refreshed_at is not None
    assert not AuditLog.objects.filter(action__startswith="auth.refresh").exists()  # no audit on success
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {body['access_token']}")
    assert client.get(ME).status_code == 200


def test_rotated_chain_keeps_working(client):
    for _ in range(3):
        res = refresh(client)
        assert res.status_code == 200
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {res.json()['access_token']}")
    assert client.get(ME).status_code == 200


def test_token_hash_only_in_database(client):
    raw = client.cookies[COOKIE].value
    assert not RefreshToken.objects.filter(token_hash=raw).exists()
    assert RefreshToken.objects.get().token_hash != raw


# --------------------------------------------------------------------------- reuse
def test_replaying_a_rotated_cookie_revokes_the_family(client):
    old = client.cookies[COOKIE].value
    first = refresh(client)
    assert first.status_code == 200
    new = first.cookies[COOKIE].value
    live_access = f"Bearer {first.json()['access_token']}"
    age_rotations()

    thief = APIClient()
    thief.cookies["sl_session"] = client.cookies["sl_session"].value
    thief.cookies[COOKIE] = old
    res = refresh(thief)
    assert res.status_code == 401 and res.json()["error"]["code"] == "refresh_reuse"
    row = UserSession.objects.get()
    assert row.revoked_at is not None and row.revoke_reason == RevokeReason.REFRESH_REUSE
    assert AuditLog.objects.filter(action="auth.refresh.reuse", outcome="DENIED", object_id=str(row.pk)).exists()

    # the legitimate holder of the newest token is out too
    victim = APIClient()
    victim.cookies[COOKIE] = new
    victim.cookies["sl_session"] = client.cookies["sl_session"].value
    assert refresh(victim).status_code == 401
    assert refresh(client).status_code == 401
    client.credentials(HTTP_AUTHORIZATION=live_access)
    r = client.get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] in {"token_revoked", "session_required"}


def test_reuse_denies_the_outstanding_access_token_by_jti(client):
    from apps.accounts.services import tokens

    jti = tokens.decode_access_token(client._credentials["HTTP_AUTHORIZATION"].split()[1])["jti"]
    old = client.cookies[COOKIE].value
    assert refresh(client).status_code == 200
    age_rotations()
    client.cookies[COOKIE] = old
    assert refresh(client).json()["error"]["code"] == "refresh_reuse"
    assert tokens.jti_denied(jti)


# --------------------------------------------------------------------------- binding
def test_refresh_cookie_of_family_a_with_session_of_b_revokes_a():
    alice = _signed_in()
    a_cookie = alice.cookies[COOKIE].value
    a_row = UserSession.objects.get()
    bob = APIClient()
    make_user("bob@example.org")
    assert login(bob, email="bob@example.org").status_code == 200
    bob.cookies[COOKIE] = a_cookie
    res = refresh(bob)
    assert res.status_code == 401 and res.json()["error"]["code"] == "refresh_invalid"
    a_row.refresh_from_db()
    assert a_row.revoked_at is not None and a_row.revoke_reason == RevokeReason.REFRESH_BINDING
    assert UserSession.objects.exclude(pk=a_row.pk).get().revoked_at is None  # bob's own family is untouched


def test_unknown_refresh_cookie_is_invalid_and_cleared(client):
    client.cookies[COOKIE] = "x" * 43
    res = refresh(client)
    assert res.status_code == 401 and res.json()["error"]["code"] == "refresh_invalid"
    assert res.cookies[COOKIE].value == "" and res.cookies[COOKIE]["max-age"] == 0
    assert AuditLog.objects.filter(action="auth.refresh", outcome="DENIED").exists()


def test_no_session_or_no_cookie_is_no_session(client):
    fresh = APIClient()
    r = refresh(fresh)
    assert r.status_code == 401 and r.json()["error"]["code"] == "no_session"
    del client.cookies[COOKIE]
    r = refresh(client)
    assert r.status_code == 401 and r.json()["error"]["code"] == "no_session"


def test_expired_family_cannot_refresh(client):
    from django.utils import timezone

    UserSession.objects.update(expires_at=timezone.now() - timezone.timedelta(seconds=1))
    assert refresh(client).status_code == 401


def test_idle_session_loses_refresh(client):
    from django.contrib.sessions.backends.cache import SessionStore

    SessionStore(client.cookies["sl_session"].value).delete()  # the 15 minute idle expiry
    r = refresh(client)
    assert r.status_code == 401 and r.json()["error"]["code"] == "no_session"


def test_csrf_is_enforced_on_refresh(csrf_client):
    from apps.core.testing import login as test_login

    test_login(csrf_client, make_user())
    assert refresh(csrf_client).status_code == 403
    token = csrf_client.get("/api/v1/csrf/").json()["csrfToken"]
    assert refresh(csrf_client, HTTP_X_CSRFTOKEN=token).status_code == 200


# --------------------------------------------------------------------------- device binding
def test_ua_version_change_is_not_drift():
    client = _signed_in(HTTP_USER_AGENT=CHROME_120)
    client.defaults["HTTP_USER_AGENT"] = CHROME_121
    assert client.get(ME).status_code == 200
    assert refresh(client).status_code == 200


def test_ua_family_change_is_drift_on_any_request():
    client = _signed_in(HTTP_USER_AGENT=CHROME_120)
    client.defaults["HTTP_USER_AGENT"] = FIREFOX
    r = client.get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_drift"
    row = UserSession.objects.get()
    assert row.revoked_at is not None and row.revoke_reason == RevokeReason.DEVICE_DRIFT
    assert AuditLog.objects.filter(action="auth.session.drift", outcome="DENIED").exists()


def test_ua_family_change_is_drift_on_refresh():
    client = _signed_in(HTTP_USER_AGENT=CHROME_120)
    client.defaults["HTTP_USER_AGENT"] = FIREFOX
    r = refresh(client)
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_drift"
    assert UserSession.objects.get().revoke_reason == RevokeReason.DEVICE_DRIFT


def test_same_slash_24_is_fine_other_slash_24_is_drift():
    client = _signed_in(REMOTE_ADDR="198.51.100.7")
    client.defaults["REMOTE_ADDR"] = "198.51.100.200"
    assert client.get(ME).status_code == 200
    client.defaults["REMOTE_ADDR"] = "198.51.101.7"
    r = client.get(ME)
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_drift"
    assert UserSession.objects.get().revoke_reason == RevokeReason.DEVICE_DRIFT


def test_ipv6_binding_uses_slash_56():
    client = _signed_in(REMOTE_ADDR="2001:db8:1:aa01::5")
    client.defaults["REMOTE_ADDR"] = "2001:db8:1:aaff::9"  # same /56
    assert client.get(ME).status_code == 200
    client.defaults["REMOTE_ADDR"] = "2001:db8:1:ab00::9"  # different /56
    assert client.get(ME).json()["error"]["code"] == "session_drift"


def test_device_helpers():
    assert device.ua_family(CHROME_120) == "chrome/windows" == device.ua_family(CHROME_121)
    assert device.ua_family("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit Version/17 Safari/604.1") == "safari/ios"
    assert device.ua_family("Mozilla/5.0 Chrome/120 Edg/120") == "edge/other"
    assert device.ua_family("") == "other/other"
    assert device.network_prefix("203.0.113.77") == "203.0.113.0"
    assert device.network_prefix("::ffff:203.0.113.77") == "203.0.113.0"
    assert device.network_prefix("2001:db8:1:aa01::5") == "2001:db8:1:aa00::"
    assert device.network_prefix(None) == "unknown" and device.network_prefix("garbage") == "unknown"


# --------------------------------------------------------------------------- limiter
def test_sixth_invalid_cookie_is_rate_limited(client):
    for _ in range(5):
        client.cookies[COOKIE] = "x" * 43
        assert refresh(client).status_code == 401
    client.cookies[COOKIE] = "x" * 43
    res = refresh(client)
    assert res.status_code == 429 and res.json()["error"]["code"] == "rate_limited"
    assert int(res["Retry-After"]) >= 1
    assert AuditLog.objects.filter(action="auth.backoff").exists()


def test_requests_without_a_cookie_do_not_count(client):
    good = client.cookies[COOKIE].value
    del client.cookies[COOKIE]
    for _ in range(12):
        assert refresh(client).json()["error"]["code"] == "no_session"
    client.cookies[COOKIE] = good
    assert refresh(client).status_code == 200


def test_successful_refreshes_do_not_accumulate_failures(client):
    for _ in range(8):
        assert refresh(client).status_code == 200


def test_backoff_applies_to_refresh_failures(client, settings):
    settings.LOGIN_BACKOFF_BASE_SECONDS = 1
    client.cookies[COOKIE] = "x" * 43
    assert refresh(client).status_code == 401
    client.cookies[COOKIE] = "x" * 43
    assert refresh(client).status_code == 401
    client.cookies[COOKIE] = "x" * 43
    res = refresh(client)
    assert res.status_code == 429 and int(res["Retry-After"]) >= 1


def test_ip_only_counter_is_threshold_only_and_normalised(settings):
    settings.REFRESH_IP_FAILURE_THRESHOLD = 3
    make_user("a@example.org")
    make_user("b@example.org")
    codes = []
    for i, email in enumerate(["a@example.org", "b@example.org", "a@example.org", "b@example.org"]):
        c = APIClient()
        c.defaults["REMOTE_ADDR"] = "2001:db8:5:5::" + str(i + 1)  # same /64
        assert login(c, email=email).status_code == 200
        c.cookies[COOKIE] = "y" * 43
        codes.append(refresh(c).status_code)
    assert codes == [401, 401, 401, 429]


# --------------------------------------------------------------------------- reuse grace window (M3)
def test_retry_within_grace_is_benign_and_keeps_the_family(client):
    from apps.accounts.services import tokens

    old = client.cookies[COOKIE].value
    first = refresh(client)  # the response is "lost": the client keeps presenting `old`
    assert first.status_code == 200
    lost_jti = tokens.decode_access_token(first.json()["access_token"])["jti"]
    client.cookies[COOKIE] = old
    retry = refresh(client)
    assert retry.status_code == 200 and retry.cookies[COOKIE].value not in (old, first.cookies[COOKIE].value)
    row = UserSession.objects.get()
    assert row.revoked_at is None
    assert [r.generation for r in RefreshToken.objects.order_by("generation")] == [0, 1, 2]
    assert RefreshToken.objects.filter(generation=1, used_at__isnull=False).exists()
    assert tokens.jti_denied(lost_jti)  # the successor the client never saw is retired
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {retry.json()['access_token']}")
    assert client.get(ME).status_code == 200


def test_retry_after_the_grace_window_revokes(client):
    old = client.cookies[COOKIE].value
    assert refresh(client).status_code == 200
    age_rotations(31)
    client.cookies[COOKIE] = old
    assert refresh(client).json()["error"]["code"] == "refresh_reuse"
    assert UserSession.objects.get().revoke_reason == RevokeReason.REFRESH_REUSE


def test_retry_inside_the_window_with_a_spent_successor_revokes(client):
    old = client.cookies[COOKIE].value
    first = refresh(client)
    assert first.status_code == 200
    assert refresh(client).status_code == 200  # the successor was used: `old` is now two generations old
    client.cookies[COOKIE] = old
    assert refresh(client).json()["error"]["code"] == "refresh_reuse"
    assert UserSession.objects.get().revoke_reason == RevokeReason.REFRESH_REUSE


def test_previous_token_with_another_session_revokes():
    alice = _signed_in()
    old = alice.cookies[COOKIE].value
    assert refresh(alice).status_code == 200
    bob = APIClient()
    make_user("bob@example.org")
    assert login(bob, email="bob@example.org").status_code == 200
    bob.cookies[COOKIE] = old
    res = refresh(bob)
    assert res.status_code == 401 and res.json()["error"]["code"] == "refresh_reuse"
    assert UserSession.objects.filter(revoke_reason=RevokeReason.REFRESH_REUSE).count() == 1


def test_benign_retry_is_refused_once_the_family_is_revoked(client):
    from apps.accounts.services.sessions import revoke_sessions

    old = client.cookies[COOKIE].value
    assert refresh(client).status_code == 200
    revoke_sessions(UserSession.objects.all(), RevokeReason.ADMIN)
    client.cookies[COOKIE] = old
    assert refresh(client).status_code == 401


# --------------------------------------------------------------------------- family switch (L3), throttle (L4)
def test_ipv4_to_ipv6_switch_is_not_drift_but_drift_inside_v6_is():
    client = _signed_in(REMOTE_ADDR="198.51.100.7")
    client.defaults["REMOTE_ADDR"] = "2001:db8:1:aa01::5"
    assert client.get(ME).status_code == 200
    assert refresh(client).status_code == 200
    client.defaults["REMOTE_ADDR"] = "2001:db8:2:aa01::5"  # different /56 inside v6: drift
    assert client.get(ME).json()["error"]["code"] == "session_drift"


def test_family_switch_with_a_different_browser_is_still_drift():
    client = _signed_in(REMOTE_ADDR="198.51.100.7", HTTP_USER_AGENT=CHROME_120)
    client.defaults.update(REMOTE_ADDR="2001:db8:1:aa01::5", HTTP_USER_AGENT=FIREFOX)
    assert client.get(ME).json()["error"]["code"] == "session_drift"


def test_throttle_keys_on_session_only_when_authenticated(rf=None):
    from django.test import RequestFactory

    from apps.accounts.throttles import RefreshRateThrottle

    def key(session):
        req = RequestFactory().post("/", REMOTE_ADDR="203.0.113.9")
        req.COOKIES["sl_session"] = "forged-session-key"
        req.session = session
        req.client_ip = "203.0.113.9"
        return RefreshRateThrottle().get_cache_key(req, None)

    assert key({}) == key({}) and "203.0.113.9" in key({})
    assert "203.0.113.9" not in key({"_sl_sid": "x"})
