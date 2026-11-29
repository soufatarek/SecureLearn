"""Throttling for /api/v1/auth/* and the DRF defaults.

Buckets are keyed by the validated client IP (request.client_ip, set from nginx's header),
not REMOTE_ADDR (one shared address behind the proxy) and not raw X-Forwarded-For (spoofable
when NUM_PROXIES is unset). Views use ``auth_throttle_classes()``: empty when the project
disables throttling (tests), so the rate can be exercised explicitly.
"""

from __future__ import annotations

from django.conf import settings
from rest_framework.throttling import AnonRateThrottle, ScopedRateThrottle, UserRateThrottle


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
