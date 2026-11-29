"""Health, CSRF bootstrap and JSON error views."""

from django.http import JsonResponse
from django.middleware.csrf import get_token
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .exceptions import error_body


def _rid(request):
    return getattr(request, "request_id", None)


@require_GET
@never_cache
def health(request):
    return JsonResponse({"status": "ok"})


@api_view(["GET"])
@permission_classes([AllowAny])  # public by design: the SPA needs a token before login
def csrf(request):
    """Returns the CSRF token for the SPA to keep in memory and send as X-CSRFToken."""
    return Response({"csrfToken": get_token(request)})


def csrf_failure(request, reason=""):
    return JsonResponse(error_body("csrf_failed", "CSRF verification failed.", _rid(request)), status=403)


def bad_request(request, exception=None):
    return JsonResponse(error_body("bad_request", "Bad request.", _rid(request)), status=400)


def permission_denied(request, exception=None):
    return JsonResponse(error_body("permission_denied", "Forbidden.", _rid(request)), status=403)


def not_found(request, exception=None):
    return JsonResponse(error_body("not_found", "Not found.", _rid(request)), status=404)


def server_error(request):
    return JsonResponse(error_body("server_error", "An unexpected error occurred.", _rid(request)), status=500)
