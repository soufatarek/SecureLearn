"""Course-delivery helpers: scoped lookups, messaging rule, attendance upsert, pagination."""

from __future__ import annotations

from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404
from rest_framework.response import Response

from apps.academics.models import CourseOffering, Enrolment, EnrolmentStatus, RoleInCourse
from apps.accounts.models import User, UserStatus
from apps.assessment.services.common import deny_if_student_rule
from apps.core.pagination import DefaultPagination
from apps.rbac import services as rbac

from .models import Attendance

MESSAGING_ROLES = frozenset({"HOD", "REGISTRAR"})


def offering_for(user, offering_id, perms) -> CourseOffering:
    """Offering reachable through ANY of ``perms``; anything else is 404 (no existence oracle)."""
    qs = rbac.scope_filter(user, CourseOffering.objects.all(), perms)
    return get_object_or_404(qs, pk=offering_id)


def staff_offering_for(user, offering_id, perm: str, *, action: str, request) -> CourseOffering:
    """offering_for for staff writes: 404 when out of scope; an audited 403 ``sod_violation`` when the
    offering is out of reach only because the caller studies in it (D25)."""
    return staff_get(user, CourseOffering.objects.all(), perm, pk=offering_id, action=action, request=request,
                     object_type="offering")


def staff_get(user, queryset, perm: str, *, pk, action: str, request, object_type: str):
    """One row of ``queryset`` reachable through staff ``perm`` for a write, else 404 (or 403 under D25)."""
    obj = rbac.scope_filter(user, queryset, perm).filter(pk=pk).first()
    if obj is None:
        deny_if_student_rule(user, queryset.filter(pk=pk), perm, action=action, request=request,
                             object_type=object_type, object_id=pk)
        raise Http404
    return obj


def holds_at(user, perm: str, obj) -> bool:
    """True if ``user`` holds ``perm`` through a grant that reaches ``obj`` (staff-side check)."""
    return rbac.has_permission(user, perm, rbac.target_for(obj))


def paginate(request, queryset, serializer_class, **context):
    paginator = DefaultPagination()
    page = paginator.paginate_queryset(queryset, request)
    data = serializer_class(page, many=True, context={"request": request, **context}).data
    return paginator.get_paginated_response(data)


def ok(data, status=200):
    return Response(data, status=status)


# ------------------------------------------------------------------ messaging
def _active_offering_ids(user):
    return Enrolment.objects.filter(user_id=user.pk, status=EnrolmentStatus.ACTIVE).values("offering_id")


def share_active_offering(a, b) -> bool:
    return Enrolment.objects.filter(
        user_id=b.pk, status=EnrolmentStatus.ACTIVE, offering_id__in=_active_offering_ids(a)
    ).exists()


def can_message(sender, recipient) -> bool:
    if sender.pk == recipient.pk:
        return False
    if any(g.role in MESSAGING_ROLES for g in rbac.active_grants(sender)):
        return True
    return share_active_offering(sender, recipient)


def contacts_for(user, limit: int = 200):
    """People the user may message by the shared-offering rule (id and name only)."""
    ids = (
        Enrolment.objects.filter(status=EnrolmentStatus.ACTIVE, offering_id__in=_active_offering_ids(user))
        .exclude(user_id=user.pk)
        .values("user_id")
    )
    return User.objects.filter(pk__in=ids, status=UserStatus.ACTIVE).order_by("full_name", "id")[:limit]


# ------------------------------------------------------------------ attendance
def students_enrolled(offering, user_ids) -> set:
    return set(
        Enrolment.objects.filter(
            offering=offering, user_id__in=user_ids, role_in_course=RoleInCourse.STUDENT,
            status=EnrolmentStatus.ACTIVE,
        ).values_list("user_id", flat=True)
    )


@transaction.atomic
def save_attendance(offering, session_date, records) -> list[Attendance]:
    """Upsert one row per (offering, student, session_date). Caller validated membership."""
    rows = []
    for rec in records:
        row, _ = Attendance.objects.update_or_create(
            offering=offering, user_id=rec["user_id"], session_date=session_date,
            defaults={"status": rec["status"]},
        )
        rows.append(row)
    return rows
