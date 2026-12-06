"""Session-bound JWT authentication for DRF (D32).

An authenticated API request needs BOTH the server-side session cookie and
``Authorization: Bearer <access JWT>``, naming the same user and registry row (``sid``). The JWT
holds no roles: authorisation stays server-side per request.

CSRF is enforced for every unsafe method, authenticated or not. DRF's stock SessionAuthentication
only checks CSRF when a user is already authenticated, which leaves anonymous POSTs (login,
password reset) open to login-CSRF. Views must NOT set ``authentication_classes = []`` (that would
disable CSRF).

Rejections are 401 ``AuthenticationFailed`` subclasses with stable codes. All but an expired token
are audited as ``auth.token.rejected`` (an expired token is normal traffic: the SPA refreshes).
"""

import logging

from django.core.cache import cache
from rest_framework.authentication import SessionAuthentication, get_authorization_header
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from rest_framework.permissions import SAFE_METHODS

from apps.accounts.services.sessions import SESSION_ROW_KEY
from apps.accounts.services.tokens import TokenExpired as _TokenExpired
from apps.accounts.services.tokens import TokenInvalid as _TokenInvalid
from apps.accounts.services.tokens import decode_access_token, jti_denied

security_logger = logging.getLogger("securelearn.security")


class CsrfFailed(PermissionDenied):
    """CSRF check failed on an API request (403 ``csrf_failed``, same code as the HTML failure view)."""

    default_code = "csrf_failed"
    default_detail = "CSRF verification failed."


class TokenExpired(AuthenticationFailed):
    default_code = "token_expired"
    default_detail = "Access token expired."


class TokenInvalid(AuthenticationFailed):
    default_code = "token_invalid"
    default_detail = "Invalid access token."


class TokenRevoked(AuthenticationFailed):
    default_code = "token_revoked"
    default_detail = "Access token revoked."


class SessionRequired(AuthenticationFailed):
    default_code = "session_required"
    default_detail = "A signed-in session is required."


class TokenSessionMismatch(AuthenticationFailed):
    default_code = "token_session_mismatch"
    default_detail = "Access token does not belong to this session."


class SessionBoundJWTAuthentication(SessionAuthentication):
    def enforce_csrf(self, request):
        try:
            super().enforce_csrf(request)
        except PermissionDenied as exc:
            raise CsrfFailed() from exc

    def _reject(self, request, exc: AuthenticationFailed, *, has_session: bool = False):
        """Log (not for expiry), audit and raise. Imported lazily: audit pulls in models.

        The audit table is append-only, so an anonymous caller must not be able to grow it without
        bound: a row is written when a session exists (the actor is known), otherwise at most once
        per network prefix and code per minute. Every rejection still goes to the security log."""
        if not isinstance(exc, TokenExpired):
            from apps.accounts.services.device import network_prefix
            from apps.audit.services import Outcome, record

            security_logger.info("access token rejected", extra={"event": "token.rejected", "code": exc.default_code})
            django_request = request._request  # DRF's request.user would re-enter this authenticator
            ip_key = network_prefix(getattr(django_request, "client_ip", None))
            if has_session or cache.add(f"tokrej:{ip_key}:{exc.default_code}", 1, 60):
                record("auth.token.rejected", request=django_request, outcome=Outcome.DENIED, object_type="token")
        raise exc

    def authenticate(self, request):
        if request.method not in SAFE_METHODS:
            self.enforce_csrf(request)  # login-CSRF protection, unchanged
        header = get_authorization_header(request)
        if not header:
            return None  # anonymous; protected views answer 401
        session_user = getattr(request._request, "user", None)
        has_session = bool(session_user and session_user.is_authenticated and session_user.is_active)
        parts = header.split()
        if len(parts) != 2 or parts[0].lower() != b"bearer":
            self._reject(request, TokenInvalid(), has_session=has_session)
        try:
            claims = decode_access_token(parts[1].decode("ascii", "strict"))
        except UnicodeDecodeError:
            self._reject(request, TokenInvalid(), has_session=has_session)
        except _TokenExpired:
            self._reject(request, TokenExpired())
        except _TokenInvalid:
            self._reject(request, TokenInvalid(), has_session=has_session)
        if jti_denied(claims["jti"]):
            self._reject(request, TokenRevoked(), has_session=has_session)
        if not has_session:
            self._reject(request, SessionRequired(), has_session=has_session)
        if claims["sub"] != str(session_user.pk) or claims["sid"] != request._request.session.get(SESSION_ROW_KEY):
            self._reject(request, TokenSessionMismatch(), has_session=has_session)
        return (session_user, claims)

    def authenticate_header(self, request):
        # Makes DRF answer 401 (not 403) for unauthenticated requests.
        return 'Bearer realm="api"'


class CsrfOnlySessionAuthentication(SessionBoundJWTAuthentication):
    """For POST /auth/refresh/: enforce CSRF, authenticate nobody, ignore any Authorization header.

    The access token is expired or absent when a client refreshes, so a stale bearer must not block
    the call. The view's credentials are the live session cookie and the refresh cookie."""

    def authenticate(self, request):
        if request.method not in SAFE_METHODS:
            self.enforce_csrf(request)
        return None


class CsrfSessionAuthentication(SessionBoundJWTAuthentication):
    """For POST /auth/logout/: enforce CSRF, ignore any Authorization header, and authenticate the
    middleware-validated session user. Sign-out must work when the access token is expired or lost."""

    def authenticate(self, request):
        if request.method not in SAFE_METHODS:
            self.enforce_csrf(request)
        user = getattr(request._request, "user", None)
        if not user or not user.is_authenticated or not user.is_active:
            return None
        return (user, None)
