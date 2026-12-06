"""Password change, reset (single-use, 15 minutes, hashed), HIBP fail-open."""

import datetime
import logging
import re
import urllib.error

import pytest
from django.core import mail
from django.core.cache import cache
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.models import PasswordReset, User, UserSession, UserStatus
from apps.accounts.services import passwords
from apps.accounts.validators import PwnedPasswordValidator
from apps.audit.models import AuditLog

from .test_api_helpers import API, NEW_PASSWORD, PASSWORD, clear_state, login, make_user  # noqa: F401

pytestmark = pytest.mark.django_db


def request_reset(client, email="alice@example.org"):
    return client.post(API + "password/reset/", {"email": email}, format="json")


def confirm(client, token, password=NEW_PASSWORD):
    return client.post(API + "password/reset/confirm/", {"token": token, "new_password": password}, format="json")


def token_from_mail() -> str:
    msg = [m for m in mail.outbox if "Reset your" in m.subject][-1]
    match = re.search(r"/password/reset#token=([A-Za-z0-9_-]+)", msg.body)
    assert match, "link must carry the token in the URL fragment"
    return match.group(1)


# --------------------------------------------------------------------------- look-alike e-mails
@pytest.mark.parametrize("real, variant", [
    ("student@example.org", "\u017ftudent@example.org"),  # PostgreSQL UPPER() folds U+017F to S
    ("info@example.org", "\u0131nfo@example.org"),  # and U+0131 to I
])
def test_reset_for_lookalike_email_sends_nothing_and_looks_unknown(api_client, real, variant):
    make_user(email=real)
    mail.outbox.clear()
    lookalike = request_reset(api_client, variant)
    unknown = request_reset(api_client, "nobody@example.org")
    assert lookalike.status_code == unknown.status_code == 202
    assert lookalike.json() == unknown.json()
    assert not [m for m in mail.outbox if "Reset your" in m.subject]
    assert request_reset(api_client, real).status_code == 202
    assert [m.to for m in mail.outbox if "Reset your" in m.subject] == [[real]]


# --------------------------------------------------------------------------- change
def test_change_password_revokes_other_sessions_keeps_current(client_for):
    user = make_user()
    client, other = client_for(user), client_for(user)
    mail.outbox.clear()
    res = client.post(API + "password/change/", {"current_password": PASSWORD, "new_password": NEW_PASSWORD},
                      format="json")
    assert res.status_code == 204
    assert client.get(API + "me/").status_code == 200
    assert other.get(API + "me/").status_code == 401
    user.refresh_from_db()
    assert user.check_password(NEW_PASSWORD) and not user.check_password(PASSWORD)
    assert user.password.startswith("argon2")
    assert UserSession.objects.filter(user=user, revoked_at__isnull=True).count() == 1
    assert [m for m in mail.outbox if "password was changed" in m.subject]
    assert AuditLog.objects.filter(action="auth.password_change", outcome="SUCCESS").exists()
    # the surviving session is still listed as current after key rotation
    sessions = client.get(API + "sessions/").json()
    assert [s["current"] for s in sessions] == [True]


def test_change_password_wrong_current_and_weak_new(client_for):
    user = make_user()
    client = client_for(user)
    wrong = client.post(API + "password/change/", {"current_password": "nope-nope-nope-1", "new_password": NEW_PASSWORD},
                        format="json")
    assert wrong.status_code == 400
    assert "current_password" in wrong.json()["error"]["fields"]
    for weak in ("short1", "password1234", "123456789012", PASSWORD, "alice@example.org"):
        res = client.post(API + "password/change/", {"current_password": PASSWORD, "new_password": weak},
                          format="json")
        assert res.status_code == 400, weak
        assert "new_password" in res.json()["error"]["fields"]
    user.refresh_from_db()
    assert user.check_password(PASSWORD)
    assert AuditLog.objects.filter(action="auth.password_change", outcome="DENIED").exists()


def test_change_password_rejects_overlong_and_unknown_fields(client_for):
    client = client_for(make_user())
    assert client.post(API + "password/change/", {"current_password": PASSWORD, "new_password": "x" * 300},
                       format="json").status_code == 400
    assert client.post(API + "password/change/", {"current_password": PASSWORD, "new_password": NEW_PASSWORD,
                                                  "user": "x"}, format="json").status_code == 400


def test_change_password_wrong_current_counts_toward_lockout(client_for):
    user = make_user()
    client = client_for(user)
    for _ in range(5):
        client.post(API + "password/change/", {"current_password": "nope-nope-nope-1", "new_password": NEW_PASSWORD},
                    format="json")
    user.refresh_from_db()
    assert user.locked_until is not None


# --------------------------------------------------------------------------- reset request
def test_reset_request_is_uniform_for_known_and_unknown(api_client):
    make_user()
    known = request_reset(api_client)
    unknown = request_reset(api_client, "ghost@example.org")
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json() == {}
    assert len(mail.outbox) == 1
    assert mail.outbox[0].to == ["alice@example.org"]


def test_reset_request_not_sent_for_inactive_accounts(api_client):
    make_user(status=UserStatus.SUSPENDED)
    assert request_reset(api_client).status_code == 202
    assert not mail.outbox and not PasswordReset.objects.exists()


def test_reset_request_validates_email_and_is_rate_limited_per_account(api_client):
    make_user()
    assert request_reset(api_client, "not-an-email").status_code == 400
    request_reset(api_client)
    request_reset(api_client)  # within a minute: no second mail
    assert len(mail.outbox) == 1


def test_token_is_stored_hashed_and_expires_in_15_minutes(api_client):
    user = make_user()
    request_reset(api_client)
    token = token_from_mail()
    row = PasswordReset.objects.get(user=user)
    assert row.token_hash == passwords.hash_token(token) and token not in row.token_hash
    assert len(row.token_hash) == 64
    ttl = (row.expires_at - row.created_at).total_seconds()
    assert 14 * 60 <= ttl <= 15 * 60 + 5


def test_reset_token_never_logged_or_audited(api_client, caplog):
    make_user()
    with caplog.at_level(logging.DEBUG):
        request_reset(api_client)
        token = token_from_mail()
        confirm(api_client, token)
    assert token not in caplog.text
    assert token not in str(list(AuditLog.objects.values()))


# --------------------------------------------------------------------------- reset confirm
def test_reset_confirm_happy_path_single_use(api_client, client_for):
    user = make_user()
    session_client = client_for(user)
    request_reset(api_client)
    token = token_from_mail()
    mail.outbox.clear()
    res = confirm(APIClient(), token)
    assert res.status_code == 200
    user.refresh_from_db()
    assert user.check_password(NEW_PASSWORD)
    assert session_client.get(API + "me/").status_code == 401  # all sessions revoked
    assert PasswordReset.objects.get(user=user).used_at is not None
    assert [m for m in mail.outbox if "password was changed" in m.subject]
    assert AuditLog.objects.filter(action="auth.password_reset.confirm", outcome="SUCCESS").exists()
    # single use
    again = confirm(APIClient(), token, "Yet-An0ther-Passphrase-77")
    assert again.status_code == 400 and "token" in again.json()["error"]["fields"]
    user.refresh_from_db()
    assert user.check_password(NEW_PASSWORD)
    # new password works for login
    assert login(APIClient(), password=NEW_PASSWORD).status_code == 200


def test_reset_clears_lockout(api_client):
    user = make_user()
    for _ in range(5):
        login(api_client, password="wrong-password-123")
    request_reset(api_client)
    confirm(api_client, token_from_mail())
    user.refresh_from_db()
    assert user.failed_logins == 0 and user.locked_until is None
    # The confirm also lifted the account limiter (H2); sign in from another address to show the
    # IP-keyed counters of the attacker's address are not what lets the owner in.
    res = api_client.post(API + "login/", {"email": "alice@example.org", "password": NEW_PASSWORD},
                          format="json", REMOTE_ADDR="10.9.9.9")
    assert res.status_code == 200


def test_reset_confirm_lifts_the_login_backoff_for_the_owner(api_client):
    make_user()
    for _ in range(5):
        login(api_client, password="wrong-password-123")
    assert login(api_client, password="wrong-password-123").status_code == 429  # limiter engaged
    request_reset(api_client)
    assert confirm(api_client, token_from_mail()).status_code == 200
    assert login(api_client, password=NEW_PASSWORD).status_code == 200  # same address, limiter lifted


def test_weak_password_on_reset_confirm_does_not_count_as_a_token_failure(api_client):
    make_user()
    request_reset(api_client)
    token = token_from_mail()
    for _ in range(8):  # more than the 5-failure threshold
        r = confirm(api_client, token, password="short")
        assert r.status_code == 400 and "new_password" in r.json()["error"]["fields"]
    assert confirm(api_client, token).status_code == 200  # token still valid and not rate limited


def test_invalid_tokens_count_but_valid_one_is_refused_once_blocked(api_client):
    make_user()
    request_reset(api_client)
    token = token_from_mail()
    for _ in range(5):
        assert confirm(api_client, "bogus-token").status_code == 400
    assert confirm(api_client, token).status_code == 429


def test_expired_token_rejected(api_client):
    user = make_user()
    request_reset(api_client)
    token = token_from_mail()
    PasswordReset.objects.filter(user=user).update(expires_at=timezone.now() - datetime.timedelta(seconds=1))
    assert confirm(api_client, token).status_code == 400
    user.refresh_from_db()
    assert user.check_password(PASSWORD)


def test_garbage_and_overlong_tokens_rejected(api_client):
    make_user()
    for token in ("", "nope", "A" * 43, "A" * 500):
        assert confirm(api_client, token).status_code == 400


def test_new_request_invalidates_older_token(api_client):
    user = make_user()
    request_reset(api_client)
    first = token_from_mail()
    PasswordReset.objects.filter(user=user).update(created_at=timezone.now() - datetime.timedelta(minutes=5))
    request_reset(api_client)
    second = token_from_mail()
    assert first != second
    assert confirm(api_client, first).status_code == 400
    assert confirm(api_client, second).status_code == 200


def test_weak_password_does_not_burn_token(api_client):
    make_user()
    request_reset(api_client)
    token = token_from_mail()
    assert confirm(api_client, token, "short").status_code == 400
    assert confirm(api_client, token).status_code == 200


def test_token_of_suspended_user_rejected(api_client):
    user = make_user()
    request_reset(api_client)
    token = token_from_mail()
    User.objects.filter(pk=user.pk).update(status=UserStatus.SUSPENDED)
    assert confirm(api_client, token).status_code == 400


# --------------------------------------------------------------------------- HIBP
def test_hibp_rejects_breached_password_via_k_anonymity(settings, monkeypatch):
    import hashlib

    settings.HIBP_ENABLED = True
    password = "Sup3r-Secret-Passphrase!"
    sha = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return f"{sha[5:]}:42\r\n0000000000000000000000000000000000A:1".encode()

    def fake_urlopen(request, timeout):
        seen["url"] = request.full_url
        return Resp()

    monkeypatch.setattr("apps.accounts.validators.urllib.request.urlopen", fake_urlopen)
    with pytest.raises(Exception) as err:
        PwnedPasswordValidator().validate(password)
    assert "breach" in str(err.value)
    assert seen["url"].endswith(sha[:5]) and sha[5:] not in seen["url"]  # only the 5-char prefix leaves


def test_hibp_fails_open_and_logs(client_for, settings, monkeypatch, caplog):
    settings.HIBP_ENABLED = True

    def down(*a, **k):
        raise urllib.error.URLError("unreachable")

    monkeypatch.setattr("apps.accounts.validators.urllib.request.urlopen", down)
    user = make_user()
    client = client_for(user)
    with caplog.at_level(logging.WARNING, logger="securelearn.security"):
        res = client.post(API + "password/change/", {"current_password": PASSWORD, "new_password": NEW_PASSWORD},
                          format="json")
    assert res.status_code == 204
    assert any(getattr(r, "event", "") == "hibp.unavailable" for r in caplog.records)


def test_locked_account_rejects_password_change_even_with_correct_password(client_for):
    user = make_user()
    client = client_for(user)
    url = API + "password/change/"
    for _ in range(5):
        res = client.post(url, {"current_password": "wrong-password-123", "new_password": NEW_PASSWORD},
                          format="json")
        assert res.status_code == 400
    res = client.post(url, {"current_password": PASSWORD, "new_password": NEW_PASSWORD}, format="json")
    assert res.status_code == 429 and res.json()["error"]["code"] == "locked"
    user.refresh_from_db()
    assert user.check_password(PASSWORD) and not user.check_password(NEW_PASSWORD)


# --------------------------------------------------------------------------- step-up concurrency
def _parallel_lock_lands_first(monkeypatch):
    """request.user is loaded before a parallel step-up failure locks the account; the view must
    re-read the row (under lock) instead of trusting that stale instance."""
    from apps.accounts.services import auth as auth_service

    real = auth_service.lock_and_refresh_lockout
    calls = []

    def wrapped(user):
        calls.append(user.pk)
        User.objects.filter(pk=user.pk).update(
            failed_logins=5, locked_until=timezone.now() + datetime.timedelta(minutes=15))
        real(user)

    monkeypatch.setattr(auth_service, "lock_and_refresh_lockout", wrapped)
    return calls


def test_password_change_sees_a_lock_set_by_a_parallel_request(client_for, monkeypatch):
    user = make_user()
    client = client_for(user)
    calls = _parallel_lock_lands_first(monkeypatch)
    res = client.post(API + "password/change/", {"current_password": PASSWORD, "new_password": NEW_PASSWORD},
                      format="json")
    assert calls == [user.pk]
    assert res.status_code == 429 and res.json()["error"]["code"] == "locked"
    user.refresh_from_db()
    assert user.check_password(PASSWORD) and not user.check_password(NEW_PASSWORD)


def test_password_change_locks_the_users_own_row(client_for, monkeypatch):
    from django.db.models.query import QuerySet

    user = make_user()
    client = client_for(user)
    real, seen = QuerySet.select_for_update, []

    def spy(self, *args, **kwargs):
        seen.append(self.model)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(QuerySet, "select_for_update", spy)
    res = client.post(API + "password/change/", {"current_password": "nope-nope-nope-1", "new_password": NEW_PASSWORD},
                      format="json")
    assert res.status_code == 400
    assert res.json()["error"]["fields"] == {"current_password": ["Incorrect password."]}  # field name kept
    assert User in seen
