"""Enforces session revocation, the 8-hour absolute lifetime and device binding.

Idle timeout (15 min) is SESSION_COOKIE_AGE with SESSION_SAVE_EVERY_REQUEST.
A session not created through services.sessions.start_session() is rejected.
A session whose device binding (browser family + network prefix) changed is revoked and the API
answers 401 ``session_drift`` (D33).
"""

from django.contrib.auth import logout
from django.http import JsonResponse

from apps.core.exceptions import error_body

from .services.sessions import clear_refresh_cookie, current_session_id, handle_drift, session_state


class SessionPolicyMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            if not user.is_active:
                logout(request)  # request.user becomes AnonymousUser; API then answers 401
            else:
                state = session_state(request, user)
                if state == "INVALID":
                    logout(request)
                elif state == "DRIFT":
                    sid = current_session_id(request)
                    handle_drift(request, user, sid)
                    if request.path.startswith("/api/"):
                        response = JsonResponse(
                            error_body("session_drift", "Your browser or network changed. Please sign in again.",
                                       getattr(request, "request_id", None)),
                            status=401)
                        clear_refresh_cookie(response)
                        return response
        return self.get_response(request)
