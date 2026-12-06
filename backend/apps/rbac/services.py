"""Scoped RBAC core. Deny by default. FROZEN: feature code calls these, they do not edit them.

Public API
----------
active_grants(user) -> tuple[Grant, ...]
has_permission(user, perm, target=None) -> bool
matching_roles(user, perm, target=None) -> set[str]
scope_filter(user, queryset, perms) -> QuerySet         # list endpoints (stops IDOR)
check_object(user, perms, obj) -> bool                  # detail endpoints
target_for(obj) / target_for_scope(scope_type, scope_id) -> ScopeTarget
grant_role(...) / revoke_grant(...)                     # the only way to create/end grants
describe_access(user) -> dict                           # payload for GET /api/v1/auth/me/
is_staff_permission(perm) / student_offering_ids(user)  # student rule (SPEC D25)
blocked_by_student_rule(user, queryset, perms) -> bool  # 404 -> audited 403 on staff writes

``target=None`` means "anywhere": the user holds the permission at some scope (used
for view-level checks; list endpoints must then scope_filter). A ScopeTarget with
all ids None is the university itself: only UNIVERSITY grants reach it.

Student rule (SPEC D25, changed with owner approval 2026-11-28): an ACTIVE STUDENT of an
offering holds no staff permission on that offering, whatever the grant's role or scope
(UNIVERSITY included). A staff permission is any code the STUDENT role does not hold in the
catalogue. Enforced in the two decision points everything else goes through:
``matching_roles`` (has_permission / require / holds_at) and ``scope_q`` (scope_filter /
check_object / offering lookups). Targets and models with no offering are unaffected.
"""

from __future__ import annotations

import datetime
import uuid
from collections.abc import Iterable
from dataclasses import dataclass

from django.apps import apps
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.core.scoping import NO_SCOPE

from . import catalogue
from .models import Role, RolePermission, ScopeType, UserRole

_CACHE_ATTR = "_sl_rbac_grants"
_STUDENT_CACHE_ATTR = "_sl_rbac_student_offerings"
# Codes the STUDENT role holds are student-facing (_own, _enrolled, message.send); everything else is staff.
_STUDENT_FACING = frozenset(catalogue.ROLE_PERMISSIONS[catalogue.STUDENT])
# Absorbs a small backward clock step (NTP, VM resume) so a new grant is active at once and a revoked one is not.
_CLOCK_STEP_MARGIN = datetime.timedelta(seconds=5)


@dataclass(frozen=True)
class Grant:
    grant_id: uuid.UUID
    role: str
    scope_type: str
    scope_id: uuid.UUID | None
    permissions: frozenset[str]
    valid_to: object = None


@dataclass(frozen=True)
class ScopeTarget:
    faculty_id: uuid.UUID | None = None
    department_id: uuid.UUID | None = None
    offering_id: uuid.UUID | None = None


UNIVERSITY = ScopeTarget()


# --------------------------------------------------------------------------- grants
def _is_usable(user) -> bool:
    return bool(user is not None and getattr(user, "is_authenticated", False) and user.is_active)


def invalidate_cache(user) -> None:
    for attr in (_CACHE_ATTR, _STUDENT_CACHE_ATTR):
        if user is not None and hasattr(user, attr):
            delattr(user, attr)


def active_grants(user) -> tuple[Grant, ...]:
    if not _is_usable(user):
        return ()
    cached = getattr(user, _CACHE_ATTR, None)
    if cached is not None:
        return cached
    now = timezone.now()
    rows = list(
        UserRole.objects.filter(user_id=user.pk, valid_from__lte=now)
        .filter(Q(valid_to__isnull=True) | Q(valid_to__gt=now))
        .select_related("role")
    )
    role_ids = {r.role_id for r in rows}
    perms_by_role: dict = {rid: set() for rid in role_ids}
    for role_id, code in RolePermission.objects.filter(role_id__in=role_ids).values_list(
        "role_id", "permission__code"
    ):
        perms_by_role[role_id].add(code)
    grants = tuple(
        Grant(r.id, r.role.code, r.scope_type, r.scope_id, frozenset(perms_by_role[r.role_id]), r.valid_to)
        for r in rows
    )
    setattr(user, _CACHE_ATTR, grants)
    return grants


def _grant_reaches(grant: Grant, target: ScopeTarget | None) -> bool:
    if target is None or grant.scope_type == ScopeType.UNIVERSITY:
        return True
    if grant.scope_type == ScopeType.FACULTY:
        return target.faculty_id is not None and target.faculty_id == grant.scope_id
    if grant.scope_type == ScopeType.DEPARTMENT:
        return target.department_id is not None and target.department_id == grant.scope_id
    if grant.scope_type == ScopeType.COURSE:
        return target.offering_id is not None and target.offering_id == grant.scope_id
    return False


def is_staff_permission(perm: str) -> bool:
    """Staff permission = a code the STUDENT role does not hold (never an _own/_enrolled code)."""
    return perm not in _STUDENT_FACING and not perm.endswith(("_own", "_enrolled"))


def student_offering_ids(user) -> frozenset:
    """Offerings where ``user`` holds an ACTIVE STUDENT enrolment (cached on the user per request)."""
    if not _is_usable(user):
        return frozenset()
    cached = getattr(user, _STUDENT_CACHE_ATTR, None)
    if cached is not None:
        return cached
    Enrolment = apps.get_model("academics", "Enrolment")
    ids = frozenset(Enrolment.objects.filter(user_id=user.pk, status="ACTIVE", role_in_course="STUDENT")
                    .values_list("offering_id", flat=True))
    setattr(user, _STUDENT_CACHE_ATTR, ids)
    return ids


def _student_rule_blocks(user, perm: str, target: ScopeTarget | None) -> bool:
    return (target is not None and target.offering_id is not None and is_staff_permission(perm)
            and target.offering_id in student_offering_ids(user))


def matching_roles(user, perm: str, target: ScopeTarget | None = None) -> set[str]:
    if _student_rule_blocks(user, perm, target):
        return set()  # D25: no staff permission on an offering you study in
    return {g.role for g in active_grants(user) if perm in g.permissions and _grant_reaches(g, target)}


def has_permission(user, perm: str, target: ScopeTarget | None = None) -> bool:
    if perm not in catalogue.PERMISSIONS:
        raise ValueError(f"Unknown permission code {perm!r}")  # typo = bug, never silently allow
    return bool(matching_roles(user, perm, target))


# --------------------------------------------------------------------------- targets
def target_for_scope(scope_type: str, scope_id) -> ScopeTarget:
    """ScopeTarget for a grant scope (resolving parents), e.g. to check who may grant at it."""
    if scope_type == ScopeType.UNIVERSITY:
        return UNIVERSITY
    if scope_type == ScopeType.FACULTY:
        Faculty = apps.get_model("academics", "Faculty")
        if not Faculty.objects.filter(pk=scope_id).exists():
            raise ValidationError("Unknown faculty")
        return ScopeTarget(faculty_id=scope_id)
    if scope_type == ScopeType.DEPARTMENT:
        Department = apps.get_model("academics", "Department")
        row = Department.objects.filter(pk=scope_id).values("faculty_id").first()
        if row is None:
            raise ValidationError("Unknown department")
        return ScopeTarget(faculty_id=row["faculty_id"], department_id=scope_id)
    if scope_type == ScopeType.COURSE:
        Offering = apps.get_model("academics", "CourseOffering")
        row = Offering.objects.filter(pk=scope_id).values(
            "course__department_id", "course__department__faculty_id"
        ).first()
        if row is None:
            raise ValidationError("Unknown course offering")
        return ScopeTarget(row["course__department__faculty_id"], row["course__department_id"], scope_id)
    raise ValidationError("Unknown scope type")


def target_for(obj) -> ScopeTarget:
    """Resolve the organisational position of any model instance from its ``rbac`` paths."""
    paths = getattr(type(obj), "rbac", NO_SCOPE)
    lookups = {k: v for k, v in (("faculty", paths.faculty), ("department", paths.department),
                                 ("offering", paths.offering)) if v}
    if not lookups:
        return UNIVERSITY
    row = type(obj)._default_manager.filter(pk=obj.pk).values(*lookups.values()).first() or {}
    return ScopeTarget(
        faculty_id=row.get(lookups.get("faculty")) if "faculty" in lookups else None,
        department_id=row.get(lookups.get("department")) if "department" in lookups else None,
        offering_id=row.get(lookups.get("offering")) if "offering" in lookups else None,
    )


# --------------------------------------------------------------------------- query scoping
def _active_student_offerings(user):
    Enrolment = apps.get_model("academics", "Enrolment")
    return Enrolment.objects.filter(user_id=user.pk, status="ACTIVE", role_in_course="STUDENT").values(
        "offering_id"
    )


def scope_q(user, model, perm: str) -> Q | None:
    """Q selecting the rows of ``model`` that ``perm`` reaches for ``user``; None = no rows."""
    return _scope_q(user, model, perm, student_rule=True)


def _scope_q(user, model, perm: str, *, student_rule: bool) -> Q | None:
    grants = [g for g in active_grants(user) if perm in g.permissions]
    if not grants:
        return None
    paths = getattr(model, "rbac", NO_SCOPE)
    if perm.endswith("_own"):
        if not paths.owner:
            return None
        q = Q()
        for path in paths.owner:
            q |= Q(**{path: user.pk})
        return q
    if perm.endswith("_enrolled"):
        if not paths.offering:
            return None
        return Q(**{f"{paths.offering}__in": _active_student_offerings(user)})
    q: Q | None = None
    for g in grants:
        if g.scope_type == ScopeType.UNIVERSITY:
            q = Q()  # everything
            break
        path = {
            ScopeType.FACULTY: paths.faculty,
            ScopeType.DEPARTMENT: paths.department,
            ScopeType.COURSE: paths.offering,
        }.get(g.scope_type)
        if path:
            clause = Q(**{path: g.scope_id})
            q = clause if q is None else q | clause
    if q is not None and student_rule and paths.offering and is_staff_permission(perm):
        studied = student_offering_ids(user)
        if studied:  # D25: never rows of offerings the user studies in (NULL offering stays visible)
            q &= ~Q(**{f"{paths.offering}__in": sorted(studied)})
    return q


def _normalise(perms) -> tuple[str, ...]:
    if isinstance(perms, str):
        return (perms,)
    return tuple(perms or ())


def _combined_q(user, model, perms, *, student_rule: bool) -> Q | None:
    combined: Q | None = None
    for perm in _normalise(perms):
        if perm not in catalogue.PERMISSIONS:
            raise ValueError(f"Unknown permission code {perm!r}")
        q = _scope_q(user, model, perm, student_rule=student_rule)
        if q is not None:
            combined = q if combined is None else combined | q
    return combined


def scope_filter(user, queryset, perms: str | Iterable[str]):
    """Restrict ``queryset`` to rows reachable through ANY of ``perms``. Deny by default."""
    combined = _combined_q(user, queryset.model, perms, student_rule=True)
    if combined is None:
        return queryset.none()
    return queryset.filter(combined)


def blocked_by_student_rule(user, queryset, perms: str | Iterable[str]) -> bool:
    """True when ``queryset`` has rows that ``perms`` would reach for ``user`` ONLY if the student
    rule (D25) were ignored. Diagnostic for staff writes that found nothing, so they can answer an
    audited 403 ``sod_violation`` instead of 404. Never grants access: callers must still deny."""
    if not _is_usable(user) or not student_offering_ids(user):
        return False
    if scope_filter(user, queryset, perms).exists():
        return False
    unruled = _combined_q(user, queryset.model, perms, student_rule=False)
    return unruled is not None and queryset.filter(unruled).exists()


def check_object(user, perms: str | Iterable[str], obj) -> bool:
    if not _is_usable(user):
        return False
    qs = type(obj)._default_manager.filter(pk=obj.pk)
    return scope_filter(user, qs, perms).exists()


def require(user, perm: str, target: ScopeTarget | None) -> None:
    """Raise PermissionDenied unless ``user`` holds ``perm`` at ``target`` (for create actions)."""
    if not has_permission(user, perm, target):
        raise PermissionDenied(perm)


# --------------------------------------------------------------------------- grants admin
def _validate_grant(user, role_code: str, scope_type: str, granted_by, via_permission: str) -> None:
    if role_code not in catalogue.ROLES:
        raise ValidationError("Unknown role")
    if scope_type not in catalogue.ROLE_ALLOWED_SCOPES[role_code]:
        raise ValidationError(f"{role_code} cannot be granted at {scope_type} scope")
    if granted_by is not None and granted_by.pk == user.pk:
        raise PermissionDenied("Separation of duties: you cannot grant roles to yourself")
    if via_permission not in catalogue.GRANTABLE_ROLES:
        raise ValidationError("Permission cannot be used to grant roles")


@transaction.atomic
def grant_role(*, user, role_code: str, scope_type: str, scope_id=None, granted_by,
               via_permission: str = "role.grant", valid_from=None, valid_to=None) -> UserRole:
    """Create a grant after enforcing: known role, allowed scope, no self-grant, the granter
    holds ``via_permission`` at the target scope, and the granter's role may grant this role.
    ``granted_by=None`` is reserved for bootstrap commands (system context)."""
    _validate_grant(user, role_code, scope_type, granted_by, via_permission)
    if scope_type == ScopeType.UNIVERSITY:
        scope_id = None
    target = target_for_scope(scope_type, scope_id)
    if granted_by is not None:
        granter_roles = matching_roles(granted_by, via_permission, target)
        allowed = set().union(*(catalogue.GRANTABLE_ROLES[via_permission].get(r, set()) for r in granter_roles))
        if role_code not in allowed:
            raise PermissionDenied("You may not grant this role at this scope")
    grant = UserRole.objects.create(
        user=user,
        role=Role.objects.get(code=role_code),
        scope_type=scope_type,
        scope_id=scope_id,
        granted_by=granted_by,
        valid_from=valid_from or timezone.now() - _CLOCK_STEP_MARGIN,
        valid_to=valid_to,
    )
    invalidate_cache(user)
    from apps.audit.services import record

    record("role.grant", actor=granted_by, object_type="user_role", object_id=grant.pk,
           actor_role=",".join(sorted(matching_roles(granted_by, via_permission, target))) if granted_by else "SYSTEM")
    return grant


@transaction.atomic
def revoke_grant(grant: UserRole, *, revoked_by, via_permission: str = "role.revoke") -> UserRole:
    if revoked_by is not None:
        target = target_for_scope(grant.scope_type, grant.scope_id)
        if not has_permission(revoked_by, via_permission, target):
            raise PermissionDenied("You may not revoke this grant")
    now = timezone.now()
    if grant.valid_to is None or grant.valid_to > now:
        grant.valid_to = max(now - _CLOCK_STEP_MARGIN, grant.valid_from + datetime.timedelta(microseconds=1))
        grant.save(update_fields=["valid_to", "updated_at"])
    invalidate_cache(grant.user)
    from apps.audit.services import record

    record("role.revoke", actor=revoked_by, object_type="user_role", object_id=grant.pk)
    return grant


# --------------------------------------------------------------------------- /me payload
def describe_access(user) -> dict:
    grants = active_grants(user)
    return {
        "roles": [
            {"role": g.role, "scope_type": g.scope_type, "scope_id": str(g.scope_id) if g.scope_id else None,
             "valid_to": g.valid_to.isoformat() if g.valid_to else None}
            for g in grants
        ],
        "permissions": sorted({p for g in grants for p in g.permissions}),
    }
