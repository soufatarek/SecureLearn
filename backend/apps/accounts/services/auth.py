"""Login orchestration: lockout, CAPTCHA, pre-auth (password passed, second factor pending),
session start and notifications.

Rules (docs/SPEC.md 8.1):
* the response never reveals whether an e-mail exists, is locked or is not ACTIVE;
* 5 failures in 15 minutes lock the account for 15 minutes; CAPTCHA is demanded from the 3rd;
* the session (cookie with an authenticated user) starts only after the second factor.
"""

from __future__ import annotations

import datetime
import hashlib
import http.client
import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core.cache import cache
from django.db.models import F, Value
from django.utils import timezone
from django.utils.module_loading import import_string

from apps.accounts.models import User, UserSession, UserStatus
from apps.accounts.services import enrolment, notifications
from apps.accounts.services.sessions import current_session_id, hash_session_key, start_session
from apps.rbac.services import active_grants

logger = logging.getLogger("securelearn.security")

TURNSTILE_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"  # fixed: never user-supplied
PREAUTH_KEY = "_sl_preauth"
WEBAUTHN_CHALLENGE_KEY = "_sl_wa_challenge"
MAX_PREAUTH_FAILURES = 5
NEW_DEVICE_HISTORY = 10

_dummy_hash: str | None = None


# --------------------------------------------------------------------------- helpers
def _window() -> int:
    return settings.LOGIN_LOCKOUT_WINDOW_SECONDS


def burn_password_check(password: str) -> None:
    """Spend the same time as a real Argon2 verification (unknown/unusable/locked accounts)."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = make_password("timing-parity-dummy-password")
    check_password(password, _dummy_hash)


def is_staff_user(user: User) -> bool:
    return any(g.role != "STUDENT" for g in active_grants(user))


def is_locked(user: User) -> bool:
    return bool(user.locked_until and user.locked_until > timezone.now())


# --------------------------------------------------------------------------- CAPTCHA
def captcha_enabled() -> bool:
    return bool(settings.TURNSTILE_ENABLED)


def _email_counter_key(email: str) -> str:
    return "login_fail_email:" + hashlib.sha256(email.encode("utf-8")).hexdigest()


def captcha_required(email: str) -> bool:
    """Keyed on the e-mail hash for known AND unknown addresses, so CAPTCHA appears identically."""
    return captcha_enabled() and int(cache.get(_email_counter_key(email), 0)) >= settings.LOGIN_CAPTCHA_THRESHOLD


def _turnstile_verdict(result: object) -> bool:
    """Accept only an explicit success for one of our hostnames. Cloudflare's always-pass test
    secret reports example.com, so it cannot satisfy a production hostname list."""
    if not isinstance(result, dict) or result.get("success") is not True:
        return False
    if result.get("hostname") not in settings.TURNSTILE_EXPECTED_HOSTNAMES:
        logger.warning("turnstile hostname mismatch", extra={"event": "turnstile.hostname_mismatch"})
        return False
    return True


def verify_turnstile(token: str | None, ip: str | None) -> bool:
    """Server-side Cloudflare Turnstile check. Fails closed when Cloudflare is unreachable."""
    if not captcha_enabled():
        return True  # TURNSTILE_ENABLED is false (dev/test, or explicit TURNSTILE_DISABLED opt-out)
    if not token or len(token) > 2048:
        return False
    fields = {"secret": settings.TURNSTILE_SECRET_KEY, "response": token}
    if ip:
        fields["remoteip"] = ip
    request = urllib.request.Request(  # noqa: S310 - fixed https URL
        TURNSTILE_URL, data=urllib.parse.urlencode(fields).encode("ascii"), method="POST")
    try:
        with urllib.request.urlopen(request, timeout=3) as response:  # nosemgrep -- fixed Turnstile URL  # nosec B310
            result = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
        logger.warning("turnstile verification unavailable", extra={"event": "turnstile.unavailable"})
        return False
    return _turnstile_verdict(result)


def check_captcha(token: str | None, ip: str | None) -> bool:
    """Pluggable: settings.TURNSTILE_VERIFIER = 'dotted.path' (callable(token, ip) -> bool)."""
    path = getattr(settings, "TURNSTILE_VERIFIER", None)
    verifier = import_string(path) if path else verify_turnstile
    return bool(verifier(token, ip))


# --------------------------------------------------------------------------- lockout
def register_failure(user: User | None, email: str) -> None:
    """Count a failed credential/second-factor attempt. Caller must RETURN (not raise) its
    error response afterwards, otherwise ATOMIC_REQUESTS rolls these counters back."""
    now = timezone.now()
    ekey = _email_counter_key(email)
    if cache.add(ekey, 1, _window()) is False:
        try:
            cache.incr(ekey)
        except ValueError:
            cache.set(ekey, 1, _window())
    if user is None:
        return
    wkey = f"login_fail_window:{user.pk}"
    # Atomic DB-side update: concurrent failures cannot lose increments, and a stale instance
    # can never write locked_until (or the counter) back over fresher values.
    rows = User.objects.filter(pk=user.pk)
    if cache.add(wkey, now.timestamp(), _window()):  # new window: the counter restarts at 1
        rows.update(failed_logins=Value(1), updated_at=now)
    else:
        rows.update(failed_logins=F("failed_logins") + 1, updated_at=now)
    user.refresh_from_db(fields=["failed_logins", "locked_until"])
    if user.failed_logins >= settings.LOGIN_LOCKOUT_THRESHOLD:
        until = now + datetime.timedelta(seconds=_window())
        rows.update(locked_until=until, updated_at=now)  # only ever SETS a lock, never clears it
        user.locked_until = until


def clear_failures(user: User) -> None:
    cache.delete(f"login_fail_window:{user.pk}")
    cache.delete(_email_counter_key(user.email))
    if user.failed_logins or user.locked_until:
        user.failed_logins = 0
        user.locked_until = None
        user.save(update_fields=["failed_logins", "locked_until", "updated_at"])


def check_credentials(user: User | None, password: str) -> bool:
    """True only for an ACTIVE, unlocked user with the right password. Always spends one hash.

    Deliberately takes NO row lock: holding one across Argon2 serialises concurrent logins for an
    existing e-mail (responses at T, 2T, 3T vs. T for an unknown one: an enumeration oracle) and
    lets a flood at one address pin every worker until the lock timeout. Instead the lockout state
    is re-read AFTER the slow hash, so a lock set by a parallel failure while this request was
    hashing still refuses a correct password (and the caller sees the account as locked, so the
    lock is not extended). register_failure is an atomic DB-side increment, so no failure is lost."""
    if user is None or not user.has_usable_password():
        burn_password_check(password)
        return False
    ok = user.check_password(password)  # also upgrades the hash if parameters changed
    user.refresh_from_db(fields=["status", "failed_logins", "locked_until"])
    return bool(ok and user.status == UserStatus.ACTIVE and not is_locked(user))


def lock_and_refresh_lockout(user: User) -> None:
    """Step-up re-authentication (a session holder re-enters the password): lock the caller's own
    row until the request transaction ends (ATOMIC_REQUESTS) and reload the lockout fields, so
    parallel step-up requests are serialised and each one's is_locked() sees every earlier
    failure. Only the session holder contends for this row, so holding it across Argon2 is fine
    here, unlike on the public login path (see check_credentials)."""
    row = User.objects.select_for_update(no_key=True).filter(pk=user.pk).values("failed_logins", "locked_until").get()
    user.failed_logins, user.locked_until = row["failed_logins"], row["locked_until"]


# --------------------------------------------------------------------------- pre-auth
def begin_preauth(request, user: User) -> None:
    request.session[PREAUTH_KEY] = {"uid": str(user.pk), "at": time.time(), "fails": 0}
    request.session.cycle_key()  # new session ID at every authentication step


def drop_preauth(request) -> None:
    request.session.pop(PREAUTH_KEY, None)
    request.session.pop(WEBAUTHN_CHALLENGE_KEY, None)


def get_preauth_user(request) -> User | None:
    data = request.session.get(PREAUTH_KEY)
    if not isinstance(data, dict):
        return None
    try:
        fresh = time.time() - float(data["at"]) <= settings.MFA_PREAUTH_TTL_SECONDS
        user = (User.objects.select_for_update(no_key=True).filter(pk=data["uid"], status=UserStatus.ACTIVE).first()
                if fresh else None)
    except (KeyError, ValueError, TypeError):
        user = None
    if user is None or is_locked(user):
        drop_preauth(request)
        return None
    return user


def note_preauth_failure(request) -> bool:
    """Returns True when the pre-auth state was dropped (too many wrong second factors)."""
    data = request.session.get(PREAUTH_KEY)
    if not isinstance(data, dict):
        return True
    data["fails"] = int(data.get("fails", 0)) + 1
    if data["fails"] >= MAX_PREAUTH_FAILURES:
        drop_preauth(request)
        return True
    request.session[PREAUTH_KEY] = data
    return False


# --------------------------------------------------------------------------- sessions
def finish_login(request, user: User) -> UserSession:
    """Second factor (if any) passed: start the real session and clear counters."""
    ip = getattr(request, "client_ip", None)
    known_ips = list(
        UserSession.objects.filter(user=user).order_by("-created_at").values_list("ip", flat=True)[:NEW_DEVICE_HISTORY]
    )
    drop_preauth(request)
    enrolment.clear_session_verified(request)  # every login starts unverified; the MFA step sets it (D26)
    clear_failures(user)
    row = start_session(request, user)
    user.last_login = timezone.now()
    user.save(update_fields=["last_login", "updated_at"])
    if ip and ip not in known_ips:
        notifications.enqueue_security_email(user.pk, "new_device")
    return row


def sync_registry_key(request) -> None:
    """Keep sessions.refresh_token_hash equal to the hash of the (rotated) session key."""
    sid = current_session_id(request)
    if sid and request.session.session_key:
        UserSession.objects.filter(id=sid).update(refresh_token_hash=hash_session_key(request.session.session_key))


def rotate_current_session(request) -> None:
    """Session-key rotation on privilege change (decision D3 'refresh rotation')."""
    request.session.cycle_key()
    sync_registry_key(request)
