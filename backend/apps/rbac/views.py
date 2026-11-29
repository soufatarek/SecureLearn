"""Role-grant management API (WP2): roles, grants, revoke, termly access review.

Scoping note (R-SCOPE): ``UserRole`` has no ``rbac`` scope paths (a grant *is* a scope), so the
visibility of grants is computed explicitly by ``grants_in_scope``: a holder of a permission at
UNIVERSITY sees all grants; at FACULTY/DEPARTMENT scope only grants whose own scope lies inside
theirs. Anything outside is a 404, never a 403.
"""

from __future__ import annotations

import datetime
import uuid

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.db.models import Max, Q
from django.utils import timezone
from rest_framework import exceptions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.academics.models import CourseOffering, Department, Enrolment, EnrolmentStatus, RoleInCourse, Term
from apps.accounts.models import User, UserStatus
from apps.audit.models import AuditLog
from apps.audit.services import Outcome, record
from apps.core.exceptions import Conflict
from apps.core.pagination import DefaultPagination

from . import catalogue
from .models import Role, RoleCode, RolePermission, ScopeType, UserRole
from .serializers import GrantCreateSerializer, GrantSerializer, ReviewItemSerializer
from .services import active_grants, grant_role, matching_roles, revoke_grant, student_offering_ids, target_for_scope


class TwoPersonRequired(Conflict):
    default_code = "two_person_required"
    default_detail = "Granting SYSADMIN requires two-person approval (use the grant_sysadmin command)."


# --------------------------------------------------------------------------- helpers
def _active_q(now) -> Q:
    return Q(valid_from__lte=now) & (Q(valid_to__isnull=True) | Q(valid_to__gt=now))


def _offerings_in_department(department_ids):
    return CourseOffering.objects.filter(course__department_id__in=department_ids).values("id")


def grants_in_scope(user, perms):
    """Grants (any validity) whose scope lies inside a scope where ``user`` holds one of ``perms``."""
    if isinstance(perms, str):
        perms = (perms,)
    wanted = set(perms)
    clause: Q | None = None
    for g in active_grants(user):
        if not (wanted & g.permissions):
            continue
        if g.scope_type == ScopeType.UNIVERSITY:
            clause = Q()
            break
        if g.scope_type == ScopeType.FACULTY:
            dept_ids = Department.objects.filter(faculty_id=g.scope_id).values("id")
            q = (
                Q(scope_type=ScopeType.FACULTY, scope_id=g.scope_id)
                | Q(scope_type=ScopeType.DEPARTMENT, scope_id__in=dept_ids)
                | Q(scope_type=ScopeType.COURSE, scope_id__in=_offerings_in_department(dept_ids))
            )
        elif g.scope_type == ScopeType.DEPARTMENT:
            q = Q(scope_type=ScopeType.DEPARTMENT, scope_id=g.scope_id) | Q(
                scope_type=ScopeType.COURSE, scope_id__in=_offerings_in_department([g.scope_id])
            )
        else:  # COURSE
            q = Q(scope_type=ScopeType.COURSE, scope_id=g.scope_id)
        clause = q if clause is None else clause | q
    if clause is None:
        return UserRole.objects.none()
    qs = UserRole.objects.filter(clause)
    studied = student_offering_ids(user)
    if studied:  # D25: never COURSE grants on offerings the caller studies in
        qs = qs.exclude(scope_type=ScopeType.COURSE, scope_id__in=sorted(studied))
    return qs


def _allowed_roles(user, holds_perm: str, grantable_key: str, target) -> set[str]:
    roles = matching_roles(user, holds_perm, target)
    return set().union(*(catalogue.GRANTABLE_ROLES[grantable_key].get(r, set()) for r in roles))


def _grant_via(user, role_code: str, target) -> str | None:
    for via in ("role.grant", "instructor.assign"):
        if role_code in _allowed_roles(user, via, via, target):
            return via
    return None


def _revoke_via(user, role_code: str, target) -> str | None:
    """Least privilege: a revoker may only end grants of roles they could themselves hand out."""
    for via, key in (("role.revoke", "role.grant"), ("instructor.assign", "instructor.assign")):
        if role_code in _allowed_roles(user, via, key, target):
            return via
    return None


def _term_end(term: Term) -> datetime.datetime:
    return datetime.datetime.combine(term.end_date, datetime.time(23, 59, 59), tzinfo=datetime.timezone.utc)


def _convert(exc: DjangoValidationError) -> exceptions.ValidationError:
    return exceptions.ValidationError({"non_field_errors": list(exc.messages)})


def _active_sysadmin_grants(now):
    return UserRole.objects.filter(role__code=RoleCode.SYSADMIN, user__status=UserStatus.ACTIVE).filter(
        _active_q(now)
    )


def _end_grant(request, grant: UserRole, *, audit_extra: str | None = None) -> UserRole:
    """Shared revoke logic for /grants/{id}/revoke/ and /access-review/{id}/revoke/."""
    now = timezone.now()
    if not grant.is_active_at(now):
        raise Conflict("This grant has already ended.")
    try:
        target = target_for_scope(grant.scope_type, grant.scope_id)
    except DjangoValidationError as exc:
        raise _convert(exc) from None
    via = _revoke_via(request.user, grant.role.code, target)
    if via is None:
        record("role.revoke", request=request, object_type="user_role", object_id=grant.pk,
               outcome=Outcome.DENIED)
        raise exceptions.PermissionDenied("You may not revoke this grant")
    if grant.role.code == RoleCode.SYSADMIN:
        active = list(_active_sysadmin_grants(now).values_list("pk", flat=True))
        if grant.pk in active and len(active) <= 1:
            raise Conflict("The last active SYSADMIN grant cannot be revoked.")
    revoke_grant(grant, revoked_by=request.user, via_permission=via)
    if grant.role.code == RoleCode.INSTRUCTOR and grant.scope_type == ScopeType.COURSE:
        still_active = UserRole.objects.filter(
            _active_q(timezone.now()), user_id=grant.user_id, role__code=RoleCode.INSTRUCTOR,
            scope_type=ScopeType.COURSE, scope_id=grant.scope_id).exists()
        if not still_active:  # keep the roster mirror (SPEC D5) in step with the grant
            Enrolment.objects.filter(user_id=grant.user_id, offering_id=grant.scope_id,
                                     role_in_course=RoleInCourse.INSTRUCTOR).update(
                status=EnrolmentStatus.WITHDRAWN, updated_at=timezone.now())
    if audit_extra:
        record(audit_extra, request=request, object_type="user_role", object_id=grant.pk)
    return grant


def _get_grant(request, perms, pk) -> UserRole:
    try:
        uuid.UUID(str(pk))
    except ValueError:
        raise exceptions.NotFound() from None
    grant = grants_in_scope(request.user, perms).select_related("user", "role").filter(pk=pk).first()
    if grant is None:
        raise exceptions.NotFound()
    return grant


# --------------------------------------------------------------------------- views
class RoleListView(APIView):
    required_permissions = {"GET": "role.view"}

    def get(self, request):
        codes: dict = {}
        for role_id, code in RolePermission.objects.values_list("role_id", "permission__code"):
            codes.setdefault(role_id, []).append(code)
        data = [
            {"code": r.code, "name": r.name, "permissions": sorted(codes.get(r.id, []))}
            for r in Role.objects.order_by("code")
        ]
        return Response(data)


class GrantListCreateView(APIView):
    required_permissions = {"GET": "role.view", "POST": ("role.grant", "instructor.assign")}

    def get(self, request):
        qs = grants_in_scope(request.user, "role.view").select_related("user", "role")
        user_id = request.query_params.get("user")
        if user_id:
            try:
                qs = qs.filter(user_id=uuid.UUID(user_id))
            except ValueError:
                raise exceptions.ValidationError({"user": ["Invalid id."]}) from None
        role = request.query_params.get("role")
        if role:
            if role not in RoleCode.values:
                raise exceptions.ValidationError({"role": ["Unknown role."]})
            qs = qs.filter(role__code=role)
        active = request.query_params.get("active")
        if active is not None:
            if active.lower() not in ("true", "false"):
                raise exceptions.ValidationError({"active": ["Use true or false."]})
            q = _active_q(timezone.now())
            qs = qs.filter(q) if active.lower() == "true" else qs.exclude(q)
        qs = qs.order_by("-valid_from", "pk")
        paginator = DefaultPagination()
        page = paginator.paginate_queryset(qs, request, view=self)
        return paginator.get_paginated_response(GrantSerializer(page, many=True).data)

    def post(self, request):
        ser = GrantCreateSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        data = ser.validated_data
        actor = request.user
        scope_type, role_code = data["scope_type"], data["role"]
        scope_id = data["scope_id"] if scope_type != ScopeType.UNIVERSITY else None

        subject = User.objects.filter(pk=data["user_id"], status=UserStatus.ACTIVE).first()
        if subject is None:
            raise exceptions.ValidationError({"user_id": ["Unknown or inactive user."]})
        if scope_type not in catalogue.ROLE_ALLOWED_SCOPES[role_code]:
            raise exceptions.ValidationError(
                {"scope_type": [f"{role_code} cannot be granted at {scope_type} scope."]}
            )
        try:
            target = target_for_scope(scope_type, scope_id)
        except DjangoValidationError as exc:
            raise exceptions.ValidationError({"scope_id": list(exc.messages)}) from None

        via = _grant_via(actor, role_code, target)
        if subject.pk == actor.pk or via is None:  # no self-grant; role/scope outside the granter's matrix
            record("role.grant", request=request, object_type="user", object_id=subject.pk,
                   outcome=Outcome.DENIED)
            raise exceptions.PermissionDenied("You may not grant this role at this scope")
        if role_code == RoleCode.SYSADMIN:
            record("role.grant.sysadmin", request=request, object_type="user", object_id=subject.pk,
                   outcome=Outcome.DENIED)
            raise TwoPersonRequired()

        valid_to = data["valid_to"]
        offering = None
        if role_code == RoleCode.INSTRUCTOR and scope_type == ScopeType.COURSE:
            offering = CourseOffering.objects.select_related("term").get(pk=scope_id)
            # Same rule as /academics/offerings/{id}/instructors/: a student of the offering can never
            # become its instructor (they could otherwise grade themselves).
            if Enrolment.objects.filter(user=subject, offering=offering,
                                        role_in_course=RoleInCourse.STUDENT).exists():
                raise Conflict("This user is on the course roster as a student.")
            term_end = _term_end(offering.term)
            if valid_to is None:
                valid_to = term_end
            elif valid_to > term_end:
                raise exceptions.ValidationError({"valid_to": ["Cannot extend beyond the end of the term."]})
        now = timezone.now()
        if valid_to is not None and valid_to <= now:
            raise exceptions.ValidationError({"valid_to": ["Must be in the future."]})
        if UserRole.objects.filter(_active_q(now), user=subject, role__code=role_code, scope_type=scope_type,
                                   scope_id=scope_id).exists():
            raise Conflict("An identical active grant already exists.")
        try:
            with transaction.atomic():
                grant = grant_role(user=subject, role_code=role_code, scope_type=scope_type, scope_id=scope_id,
                                   granted_by=actor, via_permission=via, valid_to=valid_to)
                if offering is not None:  # roster mirror (SPEC D5), as the academics endpoint does
                    Enrolment.objects.update_or_create(
                        user=subject, offering=offering,
                        defaults={"role_in_course": RoleInCourse.INSTRUCTOR, "status": EnrolmentStatus.ACTIVE})
        except DjangoValidationError as exc:
            raise _convert(exc) from None
        grant = UserRole.objects.select_related("user", "role").get(pk=grant.pk)
        return Response(GrantSerializer(grant).data, status=status.HTTP_201_CREATED)


class GrantRevokeView(APIView):
    required_permissions = {"POST": ("role.revoke", "instructor.assign")}

    def post(self, request, pk):
        grant = _get_grant(request, ("role.revoke", "instructor.assign"), pk)
        _end_grant(request, grant)
        grant.refresh_from_db()
        return Response(GrantSerializer(grant).data)


# --------------------------------------------------------------------------- access review
def _review_cutoff():
    term = Term.objects.filter(is_current=True).first()
    if term is not None:
        return datetime.datetime.combine(term.start_date, datetime.time.min, tzinfo=datetime.timezone.utc)
    return timezone.now() - datetime.timedelta(days=120)


class AccessReviewListView(APIView):
    required_permissions = {"GET": "role.review"}
    EXPIRED_WINDOW = datetime.timedelta(days=90)

    def get(self, request):
        now = timezone.now()
        qs = grants_in_scope(request.user, "role.review").select_related("user", "role")
        include_expired = request.query_params.get("include_expired", "").lower() == "true"
        visible = _active_q(now)
        if include_expired:
            visible |= Q(valid_to__lte=now, valid_to__gt=now - self.EXPIRED_WINDOW)
        qs = qs.filter(visible).order_by("role__code", "user__email", "pk")
        paginator = DefaultPagination()
        page = paginator.paginate_queryset(qs, request, view=self)
        ids = [str(g.pk) for g in page]
        last = dict(
            AuditLog.objects.filter(action="role.review.confirm", outcome=Outcome.SUCCESS,
                                    object_type="user_role", object_id__in=ids)
            .values_list("object_id").annotate(last=Max("ts"))
        )
        cutoff = _review_cutoff()
        rows = []
        for g in page:
            reviewed = last.get(str(g.pk))
            expired = g.valid_to is not None and g.valid_to <= now
            rows.append({
                "id": g.pk, "user_id": g.user_id, "user_email": g.user.email, "user_full_name": g.user.full_name,
                "role": g.role.code, "scope_type": g.scope_type, "scope_id": g.scope_id,
                "valid_from": g.valid_from, "valid_to": g.valid_to, "last_reviewed_at": reviewed,
                "expired": expired, "unreviewed": (not expired) and (reviewed is None or reviewed < cutoff),
                "no_expiry": g.valid_to is None and g.role.code != RoleCode.STUDENT,
                "is_own": g.user_id == request.user.pk,
            })
        return paginator.get_paginated_response(ReviewItemSerializer(rows, many=True).data)


class AccessReviewConfirmView(APIView):
    required_permissions = {"POST": "role.review"}

    def post(self, request, pk):
        grant = _get_grant(request, "role.review", pk)
        if grant.user_id == request.user.pk:  # separation of duties: nobody re-approves their own access
            record("role.review.confirm", request=request, object_type="user_role", object_id=grant.pk,
                   outcome=Outcome.DENIED)
            raise exceptions.PermissionDenied("You cannot review your own access")
        if not grant.is_active_at():
            raise Conflict("Only active grants can be confirmed.")
        record("role.review.confirm", request=request, object_type="user_role", object_id=grant.pk)
        return Response({"id": str(grant.pk), "confirmed": True})


class AccessReviewRevokeView(APIView):
    required_permissions = {"POST": "role.review"}

    def post(self, request, pk):
        grant = _get_grant(request, "role.review", pk)
        _end_grant(request, grant, audit_extra="role.review.revoke")
        grant.refresh_from_db()
        return Response(GrantSerializer(grant).data)
