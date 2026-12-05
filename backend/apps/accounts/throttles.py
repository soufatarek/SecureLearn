"""Throttling for /api/v1/auth/* and the DRF defaults.

Buckets are keyed by the validated client IP (request.client_ip, set from nginx's header),
not REMOTE_ADDR (one shared address behind the proxy) and not raw X-Forwarded-For (spoofable
when NUM_PROXIES is unset). Views use ``auth_throttle_classes()``: empty when the project
disables throttling (tests), so the rate can be exercised explicitly.
"""

from __future__ import annotations

import hashlib

from django.conf import settings
from rest_framework.throttling import AnonRateThrottle, ScopedRateThrottle, SimpleRateThrottle, UserRateThrottle


class ClientIPIdentMixin:
    """Use the trusted request.client_ip as the throttle identity.

    DRF's Request proxies unknown attributes to the underlying HttpRequest, where
    RequestIDMiddleware set client_ip.
    """

    def get_ident(self, request):
        return getattr(request, "client_ip", None) or super().get_ident(request)


class ClientIPAnonRateThrottle(ClientIPIdentMixin, AnonRateThrottle):
    pass


class ClientIPUserRateThrottle(ClientIPIdentMixin, UserRateThrottle):
    pass


class ClientIPScopedRateThrottle(ClientIPIdentMixin, ScopedRateThrottle):
    pass


class AuthRateThrottle(ClientIPIdentMixin, ScopedRateThrottle):
    def get_cache_key(self, request, view):
        scope = getattr(view, "throttle_scope", None)
        if not scope:
            return None
        return self.cache_format % {"scope": scope, "ident": self.get_ident(request)}


def auth_throttle_classes() -> list:
    return [AuthRateThrottle] if settings.REST_FRAMEWORK.get("DEFAULT_THROTTLE_CLASSES") else []


class NetworkPrefixScopedThrottle(ScopedRateThrottle):
    """Scoped throttle keyed on the client's network prefix (IPv4 as-is, IPv6 /64), so an IPv6 client cannot
    dodge the limit by rotating addresses inside its own /64."""

    def get_ident(self, request):
        from apps.core.net import network_prefix

        return network_prefix(getattr(request, "client_ip", None)) or super().get_ident(request)


def verify_throttle_classes() -> list:
    return [NetworkPrefixScopedThrottle] if settings.REST_FRAMEWORK.get("DEFAULT_THROTTLE_CLASSES") else []


class RefreshRateThrottle(ClientIPIdentMixin, SimpleRateThrottle):
    """POST /auth/refresh/ (scope ``refresh``). Replaces the global anon/user throttles for that view.

    Identity: SHA-256 of the session key when a session cookie is present (one browser, however
    many tabs), else the client IP. Brute-force protection is the attempt limiter, not this rate.
    """

    scope = "refresh"

    def get_cache_key(self, request, view):
        from apps.accounts.services.sessions import SESSION_ROW_KEY

        key = request.COOKIES.get(settings.SESSION_COOKIE_NAME)
        # Only an authenticated session is a stable identity; anonymous callers could mint endless
        # session keys to dodge a per-IP bucket, so they are keyed by IP.
        if key and request.session.get(SESSION_ROW_KEY):
            ident = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()
        else:
            ident = self.get_ident(request)
        return self.cache_format % {"scope": self.scope, "ident": ident}


def refresh_throttle_classes() -> list:
    return [RefreshRateThrottle] if settings.REST_FRAMEWORK.get("DEFAULT_THROTTLE_CLASSES") else []
