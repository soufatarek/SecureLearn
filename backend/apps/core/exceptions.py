"""Uniform, generic API errors.

Every error body has the shape::

    {"error": {"code": "<machine_code>", "message": "<safe text>", "request_id": "<id>",
               "fields": {...}}}   # "fields" only for validation errors

Unhandled exceptions are logged with the request ID and returned as a generic 500:
no stack traces, SQL, or internal identifiers ever reach the client.
"""

from __future__ import annotations

import logging

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError
from django.http import Http404
from rest_framework import exceptions, status
from rest_framework.response import Response
from rest_framework.serializers import as_serializer_error
from rest_framework.views import exception_handler as drf_exception_handler

logger = logging.getLogger("securelearn.errors")

_CODE_BY_CLASS = {
    exceptions.ValidationError: "validation_error",
    exceptions.ParseError: "malformed_request",
    exceptions.AuthenticationFailed: "not_authenticated",
    exceptions.NotAuthenticated: "not_authenticated",
    exceptions.PermissionDenied: "permission_denied",
    exceptions.NotFound: "not_found",
    exceptions.MethodNotAllowed: "method_not_allowed",
    exceptions.NotAcceptable: "not_acceptable",
    exceptions.UnsupportedMediaType: "unsupported_media_type",
    exceptions.Throttled: "rate_limited",
}


class Conflict(exceptions.APIException):
    status_code = status.HTTP_409_CONFLICT
    default_code = "conflict"
    default_detail = "The request conflicts with the current state."


class ConstraintConflict(Conflict):
    """A database constraint rejected the write (e.g. two identical concurrent creates)."""

    default_detail = "The request conflicts with existing data. Reload and try again."

_SAFE_MESSAGES = {
    "not_authenticated": "Authentication required.",
    "permission_denied": "You do not have permission to perform this action.",
    "not_found": "Not found.",
    "rate_limited": "Too many requests. Please try again later.",
    "unsupported_media_type": "Only application/json is accepted.",
}


def error_body(code: str, message: str, request_id: str | None, fields=None) -> dict:
    body = {"code": code, "message": message, "request_id": request_id}
    if fields is not None:
        body["fields"] = fields
    return {"error": body}


def _audit_unrecorded_denial(request, view) -> None:
    """Every 403 is a permission denial the design requires in the audit log. Views that audit
    their own refusals mark the request (apps.audit.services.record); the rest are caught here,
    e.g. create-time scope checks via rbac.services.require()."""
    from apps.audit.services import DENIAL_AUDITED_ATTR, Outcome, record

    if getattr(request, DENIAL_AUDITED_ATTR, False):
        return
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return
    try:
        record("authz.denied.exception", request=request, object_type=type(view).__name__ if view else "",
               outcome=Outcome.DENIED)
    except Exception:  # never turn a 403 into a 500
        logger.exception("could not audit permission denial")


def api_exception_handler(exc, context):
    request = context.get("request")
    request_id = getattr(request, "request_id", None) if request is not None else None

    if isinstance(exc, Http404):
        exc = exceptions.NotFound()
    elif isinstance(exc, DjangoPermissionDenied):
        exc = exceptions.PermissionDenied()
    elif isinstance(exc, DjangoValidationError):
        # Model/service-level validation (full_clean, rbac.services) is a client error, never a 500.
        exc = exceptions.ValidationError(detail=as_serializer_error(exc))
    elif isinstance(exc, IntegrityError):
        # Race on a UNIQUE/CHECK constraint. DRF marks the ATOMIC_REQUESTS transaction for rollback;
        # constraint details stay in the server log only.
        logger.warning("integrity error mapped to 409", extra={"view": type(context.get("view")).__name__})
        exc = ConstraintConflict()

    if isinstance(exc, exceptions.PermissionDenied) and request is not None:
        _audit_unrecorded_denial(request, context.get("view"))

    response = drf_exception_handler(exc, context)
    if response is None:
        logger.exception("Unhandled API exception", extra={"view": type(context.get("view")).__name__})
        return Response(
            error_body("server_error", "An unexpected error occurred.", request_id),
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    # Exact stock DRF classes get a stable code; subclasses (e.g. MfaRequired) keep their default_code.
    code = _CODE_BY_CLASS.get(type(exc)) or getattr(exc, "default_code", None) or "error"
    if code == "error":
        for cls, mapped in _CODE_BY_CLASS.items():
            if isinstance(exc, cls):
                code = mapped
                break
    # Business-rule errors may carry a custom code: raise ValidationError({...}, code="...")
    if isinstance(exc, exceptions.ValidationError):
        detail = exc.detail
        fields = detail if isinstance(detail, dict) else {"non_field_errors": detail}
        response.data = error_body("validation_error", "Invalid input.", request_id, fields)
    else:
        message = _SAFE_MESSAGES.get(code) or (str(exc.detail) if isinstance(exc.detail, str) else "Request failed.")
        response.data = error_body(code, message, request_id)
    return response
