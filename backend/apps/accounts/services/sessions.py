"""Login-session lifecycle. Every login/logout/password/MFA path MUST use these helpers.

- start_session(): rotates the session key (Django login), records a sessions row (the token
  family) with its device binding, stamps the absolute-timeout clock. Call only after password
  AND second factor pass.
- issue_tokens(): mints the access JWT and a fresh refresh token for a family (D32).
- revoke_sessions(): the ONLY place that revokes rows. It stamps the reason and deny-lists the
  live access-token ``jti``s so the tokens die immediately, not at their expiry.
- end_session() / revoke_user_sessions(): logout, password change/reset, MFA change, suspension.
- session_state(): VALID, INVALID or DRIFT (device binding changed, D33).
"""

from __future__ import annotations

import datetime
import hashlib
import logging
import secrets

from django.conf import settings
from django.contrib.auth import login as django_login
from django.contrib.auth import logout as django_logout
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import RefreshToken, RevokeReason, UserSession
from apps.accounts.services import device, tokens

SESSION_ROW_KEY = "_sl_sid"
SESSION_AUTH_AT_KEY = "_sl_auth_at"

security_logger = logging.getLogger("securelearn.security")


def hash_session_key(session_key: str) -> str:
    return hashlib.sha256(session_key.encode("ascii")).hexdigest()


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def revoke_sessions(queryset, reason: str) -> int:
    """Revoke every still-open row of ``queryset`` with ``reason`` and deny-list its live access tokens."""
    now = timezone.now()
    with transaction.atomic():
        ids = list(queryset.filter(revoked_at__isnull=True).values_list("id", flat=True))
        if not ids:
            return 0
        UserSession.objects.filter(id__in=ids).update(revoked_at=now, revoke_reason=str(reason), updated_at=now)
        live = RefreshToken.objects.filter(session_id__in=ids, access_expires_at__gt=now)
        deny_after_commit(live.values_list("access_jti", "access_expires_at"))
    return len(ids)


def deny_after_commit(pairs) -> None:
    """Deny-list ``(jti, expires_at)`` pairs once the revoking transaction has committed (a rolled-back
    revocation must not leave tokens denied, and a reader must not see the deny before the row).
    JWT_DENY_AFTER_COMMIT is False only in the test settings, whose wrapping transaction never commits."""
    pairs = list(pairs)
    if not pairs:
        return
    if settings.JWT_DENY_AFTER_COMMIT:
        transaction.on_commit(lambda: tokens.deny_many(pairs))
    else:
        tokens.deny_many(pairs)


def start_session(request, user) -> UserSession:
    now = timezone.now()
    # Re-login over an existing session: retire its registry row (it would otherwise stay live).
    old_sid = request.session.get(SESSION_ROW_KEY)
    if old_sid:
        revoke_sessions(UserSession.objects.filter(id=old_sid), RevokeReason.SUPERSEDED)
    django_login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    # Django's login() only cycles the key when no user is in the session; always issue a fresh ID.
    request.session.cycle_key()
    row = UserSession.objects.create(
        user=user,
        session_key_hash=hash_session_key(request.session.session_key),
        device_hash=device.device_hash(request),
        ua_family=device.request_ua_family(request),
        ip=getattr(request, "client_ip", None),
        expires_at=now + datetime.timedelta(seconds=settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS),
    )
    request.session[SESSION_ROW_KEY] = str(row.id)
    request.session[SESSION_AUTH_AT_KEY] = now.timestamp()
    return row


def issue_tokens(session_row: UserSession, *, generation: int):
    """(IssuedToken, raw refresh token). The raw refresh value exists only here and in the cookie."""
    issued = tokens.issue_access_token(user=session_row.user, session_row=session_row)
    refresh_raw = secrets.token_urlsafe(32)
    RefreshToken.objects.create(
        session=session_row,
        token_hash=hash_refresh_token(refresh_raw),
        generation=generation,
        access_jti=issued.jti,
        access_expires_at=issued.expires_at,
    )
    return issued, refresh_raw


def token_payload(issued) -> dict:
    return {"access_token": issued.token, "token_type": "Bearer", "expires_in": issued.expires_in}  # nosec B105 -- OAuth token_type, not a secret


def set_refresh_cookie(response, raw: str) -> None:
    # Browser-session cookie (no max_age/expires, no Domain): the server enforces the 8 h limit.
    response.set_cookie(settings.REFRESH_COOKIE_NAME, raw, secure=settings.REFRESH_COOKIE_SECURE,
                        httponly=True, samesite="Strict", path="/")


def clear_refresh_cookie(response) -> None:
    response.delete_cookie(settings.REFRESH_COOKIE_NAME, path="/", samesite="Strict")


def current_session_id(request) -> str | None:
    return request.session.get(SESSION_ROW_KEY)


def end_session(request, reason: str = RevokeReason.LOGOUT) -> None:
    sid = current_session_id(request)
    if sid:
        revoke_sessions(UserSession.objects.filter(id=sid), reason)
    django_logout(request)


def revoke_user_sessions(user, *, except_session_id: str | None = None, reason: str) -> int:
    qs = UserSession.objects.filter(user=user)
    if except_session_id:
        qs = qs.exclude(id=except_session_id)
    return revoke_sessions(qs, reason)


def session_state(request, user) -> str:
    """"VALID", "INVALID" (missing/revoked/expired/over the absolute limit) or "DRIFT" (D33)."""
    sid = request.session.get(SESSION_ROW_KEY)
    auth_at = request.session.get(SESSION_AUTH_AT_KEY)
    if not sid or auth_at is None:
        return "INVALID"
    now = timezone.now()
    if now.timestamp() - float(auth_at) > settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS:
        return "INVALID"
    found = (UserSession.objects.filter(id=sid, user=user, revoked_at__isnull=True, expires_at__gt=now)
             .values_list("device_hash", "ip").first())
    if found is None:
        return "INVALID"
    stored, stored_ip = found
    if stored and stored != device.device_hash(request):
        if device.family_switch_only(request, stored, stored_ip):
            # IPv4 <-> IPv6 (dual-stack happy eyeballs, VPN) is not drift (D33). Re-bind to the new family so
            # drift inside it is detected from now on.
            UserSession.objects.filter(id=sid).update(device_hash=device.device_hash(request),
                                                      ip=getattr(request, "client_ip", None))
            return "VALID"
        return "DRIFT"
    return "VALID"


def handle_drift(request, user, session_id) -> None:
    """Revoke the drifted family, audit it, raise the SIEM alert and log the Django session out."""
    from apps.audit.services import Outcome, record

    revoke_sessions(UserSession.objects.filter(id=session_id), RevokeReason.DEVICE_DRIFT)
    record("auth.session.drift", request=request, actor=user, object_type="session", object_id=session_id,
           outcome=Outcome.DENIED)
    security_logger.warning("session device binding changed; session revoked", extra={"event": "session.drift"})
    django_logout(request)
