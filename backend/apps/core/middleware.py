"""Foundation middleware: request IDs, body cap, extra headers, DB user context for RLS."""

from __future__ import annotations

import ipaddress
import re
import uuid

from django.conf import settings
from django.http import JsonResponse
from rest_framework.mixins import ListModelMixin

from .context import reset_context, set_context
from .db import clear_rls_user, set_rls_user
from .exceptions import error_body

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")


def _parse_ip(raw: str):
    try:
        return ipaddress.ip_address(raw.split(",")[0].strip())
    except ValueError:
        return None


def get_client_ip(request) -> str | None:
    """Client IP. CLIENT_IP_HEADER is honoured only if REMOTE_ADDR is a trusted proxy; else REMOTE_ADDR."""
    peer = _parse_ip(request.META.get("REMOTE_ADDR", ""))
    if peer is not None and any(peer in net for net in settings.TRUSTED_PROXY_IPS):
        forwarded = _parse_ip(request.META.get(settings.CLIENT_IP_HEADER, ""))
        if forwarded is not None:
            return str(forwarded)
    return str(peer) if peer is not None else None


class RequestIDMiddleware:
    """Assigns request.request_id (reusing nginx's X-Request-ID when well-formed)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        incoming = request.META.get("HTTP_X_REQUEST_ID", "")
        request.request_id = incoming if _REQUEST_ID_RE.match(incoming) else uuid.uuid4().hex
        request.client_ip = get_client_ip(request)
        token = set_context(request_id=request.request_id, ip=request.client_ip, user_id=None)
        try:
            response = self.get_response(request)
        finally:
            reset_context(token)
        response["X-Request-ID"] = request.request_id
        return response


def _is_upload_request(request) -> bool:
    """POST to the coursework upload route (WP2): the only route allowed a body above 1 MB."""
    return request.method == "POST" and re.fullmatch(settings.UPLOAD_PATH_REGEX, request.path) is not None


class BodySizeLimitMiddleware:
    """Rejects bodies over MAX_REQUEST_BODY_BYTES (1 MB) before they are read. The coursework upload route
    (POST, UPLOAD_PATH_REGEX) gets UPLOAD_MAX_REQUEST_BODY_BYTES instead (10 MB file plus multipart framing)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        try:
            length = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        limit = settings.UPLOAD_MAX_REQUEST_BODY_BYTES if _is_upload_request(request) else settings.MAX_REQUEST_BODY_BYTES
        if length > limit:
            return JsonResponse(
                {"error": {"code": "payload_too_large", "message": "Request body too large.",
                           "request_id": getattr(request, "request_id", None)}},
                status=413,
            )
        return self.get_response(request)


class SecurityHeadersMiddleware:
    """Headers Django does not set itself. API responses are never cached."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("Permissions-Policy", settings.PERMISSIONS_POLICY)
        response.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if request.path.startswith("/api/"):
            response["Cache-Control"] = "no-store"
            response["Pragma"] = "no-cache"
        return response


class DatabaseUserContextMiddleware:
    """After authentication: put the user id into the log context and the Postgres RLS GUC.

    Must run after AuthenticationMiddleware and SessionPolicyMiddleware.

    Connections are persistent (CONN_MAX_AGE) and the GUC is session-scoped, so it is written at the start of
    EVERY request: the user's id, or empty for an anonymous request (fail closed, even if an earlier request on
    this connection left a value behind). The anonymous reset only runs on an already open connection, so it
    never opens one. It is cleared again afterwards.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        user_id = str(user.pk) if user is not None and user.is_authenticated else None
        token = set_context(user_id=user_id)
        if user_id:
            set_rls_user(user_id)
        else:
            clear_rls_user()
        try:
            return self.get_response(request)
        finally:
            clear_rls_user()
            reset_context(token)


class QueryParamAllowlistMiddleware:
    """Rejects query parameters a view does not declare, and repeated parameters (D31, M05-02).

    Views declare ``allowed_query_params``; list views also accept ``page`` and ``page_size``.
    Runs before authentication on purpose: the answer depends only on the URL and leaks nothing.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        if not request.path.startswith("/api/"):
            return None
        cls = getattr(view_func, "cls", None) or getattr(view_func, "view_class", None)
        allowed = set(getattr(cls, "allowed_query_params", ()))
        if (isinstance(cls, type) and issubclass(cls, ListModelMixin)) or getattr(cls, "paginated", False):
            allowed |= {"page", "page_size"}
        problems = {}
        for key in request.GET:
            if key not in allowed:
                problems[key] = ["Unknown query parameter."]
            elif len(request.GET.getlist(key)) > 1:
                problems[key] = ["Repeated query parameter."]
        if problems:
            return JsonResponse(
                error_body("validation_error", "Invalid input.", getattr(request, "request_id", None), problems),
                status=400)
        return None
