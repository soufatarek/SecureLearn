"""Out-of-band proof for binding a second factor from a session that never passed one (decision D26).

Without it, whoever signs in to an account that has no factor (with nothing but the password)
could enrol their own authenticator and keep the account (trust on first use). So a session that
has not passed a second factor must present a single-use enrolment code, e-mailed to the account
address, to ``mfa/totp/confirm/`` or ``mfa/webauthn/register/verify/``.

The requirement is bound to the SESSION, not to account state: a session counts as MFA-verified
only after it signed in with a factor (``_MfaLoginView.succeeded``) or itself bound one with a
code. A rule such as "staff with no factor right now" would let a request that was already in
flight when the owner enrolled skip the code, because by then a factor exists.

Only the SHA-256 of the code is kept, in the cache (Redis in production), with a short TTL; a
new code replaces the previous one. The raw code exists only in the e-mail and is never logged.
Single use is the atomic ``cache.delete`` (True for exactly one caller).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets

from django.core.cache import cache

from apps.accounts.models import User

logger = logging.getLogger("securelearn.security")

MFA_VERIFIED_KEY = "_sl_mfa_verified"  # server-side session flag
ENROLMENT_CODE_TTL_SECONDS = 15 * 60
ENROLMENT_CODE_MIN_INTERVAL_SECONDS = 60  # at most one mail per account per minute
ENROLMENT_CODES_PER_HOUR = 5
MAX_CODE_LENGTH = 128


def _key(user: User) -> str:
    return f"mfa_enrol_code:{user.pk}"


def _sent_key(user: User) -> str:
    return f"mfa_enrol_sent:{user.pk}"


def _hour_key(user: User) -> str:
    return f"mfa_enrol_hour:{user.pk}"


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- session state
def mark_session_verified(request) -> None:
    """This session passed a second factor (sign-in with a factor, or binding one with a code)."""
    request.session[MFA_VERIFIED_KEY] = True


def clear_session_verified(request) -> None:
    request.session.pop(MFA_VERIFIED_KEY, None)


def code_required(request) -> bool:
    return request.session.get(MFA_VERIFIED_KEY) is not True


# --------------------------------------------------------------------------- codes
def issue_code(user: User) -> str | None:
    """Returns a fresh raw code (replacing any earlier one), or None when rate limited."""
    if not cache.add(_sent_key(user), 1, ENROLMENT_CODE_MIN_INTERVAL_SECONDS):
        return None
    cache.add(_hour_key(user), 0, 60 * 60)  # fixed window from the first code of the hour
    try:
        issued = cache.incr(_hour_key(user))
    except ValueError:  # expired between add and incr
        cache.set(_hour_key(user), 1, 60 * 60)
        issued = 1
    if issued > ENROLMENT_CODES_PER_HOUR:
        logger.warning("enrolment code hourly cap reached", extra={"event": "mfa.enrolment_code.capped"})
        return None
    code = secrets.token_urlsafe(18)  # 144 bits
    cache.set(_key(user), _hash(code), ENROLMENT_CODE_TTL_SECONDS)
    return code


def withdraw_code(user: User) -> None:
    """The mail could not be sent: forget the code and its rate-limit marks so a retry re-mints."""
    cache.delete_many([_key(user), _sent_key(user)])
    try:
        cache.decr(_hour_key(user))
    except ValueError:
        pass


def check_code(user: User, code) -> bool:
    """Constant-time comparison against the current code; does not consume it."""
    if not isinstance(code, str) or not code or len(code) > MAX_CODE_LENGTH:
        return False
    stored = cache.get(_key(user))
    return isinstance(stored, str) and hmac.compare_digest(stored, _hash(code))


def consume_code(user: User, code) -> bool:
    """Burns the code. True for exactly one of any number of concurrent callers."""
    return check_code(user, code) and bool(cache.delete(_key(user)))
