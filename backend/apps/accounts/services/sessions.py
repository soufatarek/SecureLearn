"""Login-session lifecycle. WP1's login/logout/password views MUST use these helpers.

- start_session(): rotates the session key (Django login), records a sessions row,
  stamps the absolute-timeout clock. Call only after password AND second factor pass.
- end_session(): revokes the row and flushes the session (logout).
- revoke_user_sessions(): on password change/reset, MFA change, suspension.
"""

from __future__ import annotations

import datetime
import hashlib

from django.conf import settings
from django.contrib.auth import login as django_login
from django.contrib.auth import logout as django_logout
from django.utils import timezone

from apps.accounts.models import UserSession

SESSION_ROW_KEY = "_sl_sid"
SESSION_AUTH_AT_KEY = "_sl_auth_at"


def hash_session_key(session_key: str) -> str:
    return hashlib.sha256(session_key.encode("ascii")).hexdigest()


def start_session(request, user) -> UserSession:
    now = timezone.now()
    # Re-login over an existing session: retire its registry row (it would otherwise stay live).
    old_sid = request.session.get(SESSION_ROW_KEY)
    if old_sid:
        UserSession.objects.filter(id=old_sid, revoked_at__isnull=True).update(revoked_at=now)
    django_login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    # Django's login() only cycles the key when no user is in the session; always issue a fresh ID.
    request.session.cycle_key()
    row = UserSession.objects.create(
        user=user,
        refresh_token_hash=hash_session_key(request.session.session_key),
        ip=getattr(request, "client_ip", None),
        expires_at=now + datetime.timedelta(seconds=settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS),
    )
    request.session[SESSION_ROW_KEY] = str(row.id)
    request.session[SESSION_AUTH_AT_KEY] = now.timestamp()
    return row


def current_session_id(request) -> str | None:
    return request.session.get(SESSION_ROW_KEY)


def end_session(request) -> None:
    sid = current_session_id(request)
    if sid:
        UserSession.objects.filter(id=sid, revoked_at__isnull=True).update(revoked_at=timezone.now())
    django_logout(request)


def revoke_user_sessions(user, *, except_session_id: str | None = None) -> int:
    qs = UserSession.objects.filter(user=user, revoked_at__isnull=True)
    if except_session_id:
        qs = qs.exclude(id=except_session_id)
    return qs.update(revoked_at=timezone.now())


def session_is_valid(request, user) -> bool:
    sid = request.session.get(SESSION_ROW_KEY)
    auth_at = request.session.get(SESSION_AUTH_AT_KEY)
    if not sid or auth_at is None:
        return False
    now = timezone.now()
    if now.timestamp() - float(auth_at) > settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS:
        return False
    return UserSession.objects.filter(id=sid, user=user, revoked_at__isnull=True, expires_at__gt=now).exists()
