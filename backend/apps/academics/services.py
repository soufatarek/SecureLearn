"""Business rules for enrolment, offering lifecycle and instructor assignment.

Authorisation (who may call these) is checked by the views; the rbac services still enforce
who may *grant* (``grant_role``) and who may *revoke* (``revoke_grant``).
"""

from __future__ import annotations

import datetime

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework import exceptions

from apps.accounts.models import User, UserStatus
from apps.core.exceptions import Conflict
from apps.rbac.models import ScopeType, UserRole
from apps.rbac.services import grant_role, has_permission, invalidate_cache, revoke_grant, target_for_scope

from .models import CourseOffering, Enrolment, EnrolmentStatus, OfferingStatus, RoleInCourse


def is_student_of(user, offering) -> bool:
    """True when ``user`` holds an ACTIVE STUDENT enrolment in ``offering`` (separation of duties:
    such a user must never act as staff on that offering, whatever scope their staff grant has)."""
    if user is None or not getattr(user, "pk", None) or offering is None:
        return False
    return Enrolment.objects.filter(user_id=user.pk, offering_id=offering.pk, role_in_course=RoleInCourse.STUDENT,
                                    status=EnrolmentStatus.ACTIVE).exists()


# --------------------------------------------------------------------------- offering lifecycle
_ALLOWED_TRANSITIONS = {
    OfferingStatus.DRAFT: {OfferingStatus.OPEN},
    OfferingStatus.OPEN: {OfferingStatus.CLOSED},
    OfferingStatus.CLOSED: {OfferingStatus.ARCHIVED, OfferingStatus.OPEN},
    OfferingStatus.ARCHIVED: set(),
}


def check_status_transition(current: str, new: str) -> None:
    if new == current:
        return
    if new not in _ALLOWED_TRANSITIONS.get(current, set()):
        raise Conflict(f"An offering cannot move from {current} to {new}.")


# --------------------------------------------------------------------------- helpers
def _active_grants(role_code: str):
    now = timezone.now()
    return UserRole.objects.filter(role__code=role_code, valid_from__lte=now).filter(
        Q(valid_to__isnull=True) | Q(valid_to__gt=now)
    )


def term_end_utc(offering: CourseOffering) -> datetime.datetime:
    end = offering.term.end_date
    return datetime.datetime.combine(end, datetime.time(23, 59, 59), tzinfo=datetime.timezone.utc)


def _get_active_user(user_id) -> User:
    user = User.objects.filter(pk=user_id, status=UserStatus.ACTIVE).first()
    if user is None:
        raise exceptions.ValidationError({"user_id": ["No active user with this id."]})
    return user


def _instructor_grants(offering: CourseOffering):
    return _active_grants("INSTRUCTOR").filter(scope_type=ScopeType.COURSE, scope_id=offering.pk)


# --------------------------------------------------------------------------- student enrolment
@transaction.atomic
def enrol_student(*, offering: CourseOffering, user_id) -> tuple[Enrolment, bool]:
    """Enrol a user as STUDENT. Returns (enrolment, created). Idempotent: an ACTIVE row is
    returned unchanged, a WITHDRAWN row is reactivated."""
    if offering.status not in (OfferingStatus.DRAFT, OfferingStatus.OPEN):
        raise Conflict("Enrolment is only possible while the offering is DRAFT or OPEN.")
    user = _get_active_user(user_id)
    if not _active_grants("STUDENT").filter(user=user).exists():
        raise exceptions.ValidationError({"user_id": ["User does not hold an active STUDENT role."]})
    existing = Enrolment.objects.select_for_update().filter(user=user, offering=offering).first()
    if existing is None:
        try:
            with transaction.atomic():  # savepoint: a concurrent identical enrol hits the UNIQUE constraint
                created = Enrolment.objects.create(user=user, offering=offering, role_in_course=RoleInCourse.STUDENT,
                                                   status=EnrolmentStatus.ACTIVE)
                invalidate_cache(user)
                return created, True
        except IntegrityError:
            raise Conflict("This user was enrolled concurrently; reload the roster.") from None
    if existing.role_in_course != RoleInCourse.STUDENT:
        raise Conflict("This user is on the course roster as an instructor.")
    if existing.status == EnrolmentStatus.ACTIVE:
        return existing, False
    if existing.status == EnrolmentStatus.WITHDRAWN:
        existing.status = EnrolmentStatus.ACTIVE
        existing.save(update_fields=["status", "updated_at"])
        invalidate_cache(user)
        return existing, False
    raise Conflict("The enrolment is already completed.")


def change_enrolment_status(enrolment: Enrolment, new_status: str) -> Enrolment:
    if enrolment.role_in_course != RoleInCourse.STUDENT:
        raise Conflict("Instructor roster entries are managed through the instructors endpoint.")
    if enrolment.status != EnrolmentStatus.ACTIVE:
        raise Conflict(f"Only ACTIVE enrolments can change status (currently {enrolment.status}).")
    enrolment.status = new_status
    enrolment.save(update_fields=["status", "updated_at"])
    invalidate_cache(enrolment.user)
    return enrolment


# --------------------------------------------------------------------------- instructors
def list_instructor_grants(offering: CourseOffering):
    return _instructor_grants(offering).select_related("user").order_by("user__full_name", "id")


def assign_via_permission(actor, offering: CourseOffering) -> str:
    """Which grant permission the actor holds at this offering (HoD or registrar)."""
    target = target_for_scope(ScopeType.COURSE, offering.pk)
    for perm in ("instructor.assign", "role.grant"):
        if has_permission(actor, perm, target):
            return perm
    raise exceptions.PermissionDenied()


@transaction.atomic
def assign_instructor(*, offering: CourseOffering, user_id, assigned_by) -> tuple[UserRole, Enrolment]:
    """One transaction: term-limited COURSE-scope INSTRUCTOR grant + roster mirror."""
    if offering.status == OfferingStatus.ARCHIVED:
        raise Conflict("Instructors cannot be assigned to an archived offering.")
    user = _get_active_user(user_id)
    valid_to = term_end_utc(offering)
    if valid_to <= timezone.now():
        raise Conflict("The term of this offering has already ended.")
    if _instructor_grants(offering).filter(user=user).exists():
        raise Conflict("This user is already an instructor of the offering.")
    roster = Enrolment.objects.select_for_update().filter(user=user, offering=offering).first()
    if roster is not None and roster.role_in_course != RoleInCourse.INSTRUCTOR:
        raise Conflict("This user is on the course roster as a student.")
    via = assign_via_permission(assigned_by, offering)
    try:
        grant = grant_role(user=user, role_code="INSTRUCTOR", scope_type=ScopeType.COURSE, scope_id=offering.pk,
                           granted_by=assigned_by, via_permission=via, valid_to=valid_to)
    except DjangoPermissionDenied as exc:
        raise exceptions.PermissionDenied(str(exc) or None) from exc
    except DjangoValidationError as exc:
        raise exceptions.ValidationError({"user_id": list(exc.messages)}) from exc
    if roster is None:
        roster = Enrolment.objects.create(user=user, offering=offering, role_in_course=RoleInCourse.INSTRUCTOR,
                                          status=EnrolmentStatus.ACTIVE)
    elif roster.status != EnrolmentStatus.ACTIVE:
        roster.status = EnrolmentStatus.ACTIVE
        roster.save(update_fields=["status", "updated_at"])
    return grant, roster


@transaction.atomic
def unassign_instructor(*, offering: CourseOffering, user_id, revoked_by) -> int:
    """Revoke the user's active INSTRUCTOR grants on the offering and withdraw the roster row.
    Returns the number of grants ended; raises NotFound when there was none."""
    grants = list(_instructor_grants(offering).filter(user_id=user_id).select_related("user"))
    if not grants:
        raise exceptions.NotFound()
    via = assign_via_permission(revoked_by, offering)
    for grant in grants:
        try:
            revoke_grant(grant, revoked_by=revoked_by, via_permission=via)
        except DjangoPermissionDenied as exc:
            raise exceptions.PermissionDenied(str(exc) or None) from exc
    Enrolment.objects.filter(user_id=user_id, offering=offering, role_in_course=RoleInCourse.INSTRUCTOR).update(
        status=EnrolmentStatus.WITHDRAWN, updated_at=timezone.now())
    return len(grants)
