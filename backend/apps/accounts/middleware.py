"""Enforces session revocation and the 12-hour absolute session lifetime.

Idle timeout (30 min) is SESSION_COOKIE_AGE with SESSION_SAVE_EVERY_REQUEST.
A session not created through services.sessions.start_session() is rejected.
"""

from django.contrib.auth import logout

from .services.sessions import session_is_valid


class SessionPolicyMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            if not user.is_active or not session_is_valid(request, user):
                logout(request)  # request.user becomes AnonymousUser; API then answers 401
        return self.get_response(request)
