"""DRF integration of scoped RBAC. ScopedPermission is the global default permission class.

Usage in a view (see docs/SPEC.md "Writing an endpoint")::

    class GradeViewSet(ScopedQuerysetMixin, viewsets.ModelViewSet):
        queryset = Grade.objects.all()
        required_permissions = {
            "list": ("grade.view", "grade.view_own"),   # any of
            "retrieve": ("grade.view", "grade.view_own"),
            "create": "grade.enter",
        }

Rules
* A view/action without an entry in ``required_permissions`` is denied (deny by default).
  Keys are ViewSet action names, or HTTP methods ("GET", "POST", ...) for APIViews.
* has_permission: the user is authenticated, ACTIVE and holds one of the codes at some scope.
* ScopedQuerysetMixin narrows every queryset to the user's scope, so out-of-scope ids 404
  (no existence oracle) before has_object_permission runs.
* has_object_permission re-checks the object against the scope (defence in depth).
* Create actions have no object yet: call ``rbac.services.require(user, perm, target_for(parent))``.
* Public endpoints declare ``permission_classes = [AllowAny]``; SELF endpoints declare
  ``permission_classes = [IsActiveUser]``. Both must be listed in SPEC as reviewed exceptions.
* MFA_REQUIRED_FOR_STAFF: staff without a factor are refused by ScopedPermission and by
  IsActiveUser alike; only views with ``mfa_enrolment_allowed = True`` (the MFA enrolment page,
  SPEC 8.1) are reachable. AllowAny views are unaffected.
"""

from __future__ import annotations

from django.conf import settings
from rest_framework import exceptions
from rest_framework.permissions import BasePermission

from . import services


class MfaRequired(exceptions.PermissionDenied):
    """Staff account without MFA: only the MFA enrolment endpoints (mfa_enrolment_allowed) remain usable."""

    default_detail = "Multi-factor authentication must be enabled for staff accounts."
    default_code = "mfa_required"


def _is_staff(user) -> bool:
    return any(g.role != "STUDENT" for g in services.active_grants(user))


def required_for(request, view) -> tuple[str, ...]:
    mapping = getattr(view, "required_permissions", None) or {}
    method = request.method.upper()
    action = getattr(view, "action", None)
    perms = mapping.get(action) if action else None
    if perms is None:
        perms = mapping.get(method)
    if perms is None and method == "HEAD":
        perms = mapping.get("GET")
    return services._normalise(perms)


def _audit_denied(request, view, *, reason: str, obj=None) -> None:
    from apps.audit.services import Outcome, record

    record(
        f"authz.denied.{reason}",
        request=request,
        object_type=type(obj).__name__.lower() if obj is not None else type(view).__name__,
        object_id=getattr(obj, "pk", "") if obj is not None else "",
        outcome=Outcome.DENIED,
    )


def _enforce_staff_mfa(request, view) -> None:
    """MFA_REQUIRED_FOR_STAFF: a staff account without a factor holds an enrolment-only session
    (SPEC 8.1). Audit and raise MfaRequired (403 ``mfa_required``) for the caller to propagate."""
    user = request.user
    if settings.MFA_REQUIRED_FOR_STAFF and not user.mfa_enabled and _is_staff(user):
        _audit_denied(request, view, reason="mfa_required")
        raise MfaRequired()


class IsActiveUser(BasePermission):
    """SELF endpoints: any authenticated ACTIVE user, acting only on request.user.

    Staff without MFA are refused here too (deny by default). Only the endpoints the enrolment
    page needs opt out, with ``mfa_enrolment_allowed = True`` on the view (SPEC 8.1)."""

    def has_permission(self, request, view):
        user = request.user
        if not (user and user.is_authenticated and user.is_active):
            return False  # DRF answers 401
        if not getattr(view, "mfa_enrolment_allowed", False):
            _enforce_staff_mfa(request, view)
        return True


class ScopedPermission(BasePermission):
    def has_permission(self, request, view):
        user = request.user
        if not (user and user.is_authenticated and user.is_active):
            return False  # DRF answers 401
        _enforce_staff_mfa(request, view)  # no opt-out: RBAC endpoints always need MFA for staff
        perms = required_for(request, view)
        if not perms:
            _audit_denied(request, view, reason="undeclared")
            return False
        roles = set()
        for perm in perms:
            roles |= services.matching_roles(user, perm)
        if not roles:
            _audit_denied(request, view, reason="permission")
            return False
        request.rbac_permissions = perms
        request.rbac_roles = sorted(roles)
        return True

    def has_object_permission(self, request, view, obj):
        perms = required_for(request, view)
        if perms and services.check_object(request.user, perms, obj):
            return True
        _audit_denied(request, view, reason="object", obj=obj)
        return False


class ScopedQuerysetMixin:
    """Applies rbac.services.scope_filter with the action's required permissions."""

    def get_queryset(self):
        queryset = super().get_queryset()
        perms = required_for(self.request, self)
        return services.scope_filter(self.request.user, queryset, perms)
