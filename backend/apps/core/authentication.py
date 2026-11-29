"""Cookie-session authentication for DRF with CSRF enforced on every unsafe request.

DRF's stock SessionAuthentication only checks CSRF when a user is already
authenticated, which leaves anonymous POSTs (login, password reset) open to
login-CSRF. This class enforces CSRF for all unsafe methods, authenticated or not.
Views must NOT set ``authentication_classes = []`` (that would disable CSRF).
"""

from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import SAFE_METHODS


class StrictSessionAuthentication(SessionAuthentication):
    def authenticate(self, request):
        if request.method not in SAFE_METHODS:
            self.enforce_csrf(request)
        user = getattr(request._request, "user", None)
        if not user or not user.is_authenticated or not user.is_active:
            return None
        return (user, None)

    def authenticate_header(self, request):
        # Makes DRF answer 401 (not 403) for unauthenticated requests.
        return 'Session realm="api"'
