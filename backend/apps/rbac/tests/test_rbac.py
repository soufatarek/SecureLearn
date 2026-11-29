import datetime
from decimal import Decimal

import pytest
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.academics.models import Enrolment
from apps.assessment.models import AssessmentType, Grade, GradeStatus
from apps.rbac import catalogue
from apps.rbac.models import Role, RolePermission, ScopeType, UserRole
from apps.rbac.services import (
    UNIVERSITY,
    check_object,
    grant_role,
    has_permission,
    invalidate_cache,
    revoke_grant,
    scope_filter,
    target_for,
)

pytestmark = pytest.mark.django_db


def make_grade(world, student, offering, status=GradeStatus.DRAFT, grader=None):
    enrolment = Enrolment.objects.get(user=student, offering=offering)
    return Grade.objects.create(
        enrolment=enrolment, assessment_type=AssessmentType.FINAL, assessment_id=offering.pk,
        score=Decimal("70.00"), status=status, graded_by=grader or world.instructor_cs,
    )


def test_catalogue_is_consistent_and_seeded():
    catalogue.validate_catalogue()
    assert Role.objects.count() == 6
    for role_code, perms in catalogue.ROLE_PERMISSIONS.items():
        seeded = set(RolePermission.objects.filter(role__code=role_code).values_list("permission__code", flat=True))
        assert seeded == perms, role_code


def test_separation_of_duty_in_matrix():
    assert "grade.enter" not in catalogue.ROLE_PERMISSIONS["HOD"]  # HOD cannot edit grades directly
    assert not (catalogue.ROLE_PERMISSIONS["AUDITOR"] - {p for p in catalogue.PERMISSIONS
                                                         if p.endswith((".view", ".verify"))})
    assert not any(p.startswith(("grade", "submission")) for p in catalogue.ROLE_PERMISSIONS["SYSADMIN"])


def test_unknown_permission_code_is_a_bug(world):
    with pytest.raises(ValueError):
        has_permission(world.student, "grade.teleport")


def test_department_scope_reaches_only_own_department(world):
    cs = target_for(world.offering_cs)
    math = target_for(world.offering_math)
    assert has_permission(world.hod_cs, "grade.approve", cs)
    assert not has_permission(world.hod_cs, "grade.approve", math)
    assert not has_permission(world.hod_cs, "grade.approve", UNIVERSITY)


def test_course_scope_and_queryset_filter(world):
    g_cs = make_grade(world, world.student, world.offering_cs)
    g_math = make_grade(world, world.student, world.offering_math, grader=world.instructor_math)
    visible = set(scope_filter(world.instructor_cs, Grade.objects.all(), "grade.view"))
    assert visible == {g_cs}
    assert check_object(world.instructor_cs, "grade.view", g_cs)
    assert not check_object(world.instructor_cs, "grade.view", g_math)  # IDOR blocked
    assert set(scope_filter(world.registrar, Grade.objects.all(), "grade.view")) == {g_cs, g_math}


def test_own_scope_for_students(world):
    mine = make_grade(world, world.student, world.offering_math, grader=world.instructor_math)
    other = make_grade(world, world.student_other, world.offering_math, grader=world.instructor_math)
    visible = set(scope_filter(world.student, Grade.objects.all(), ("grade.view", "grade.view_own")))
    assert visible == {mine}
    assert not check_object(world.student, "grade.view_own", other)


def test_expired_grant_gives_nothing(world):
    grant = UserRole.objects.get(user=world.instructor_cs, role__code="INSTRUCTOR")
    UserRole.objects.filter(pk=grant.pk).update(valid_to=timezone.now() - datetime.timedelta(seconds=1),
                                                valid_from=timezone.now() - datetime.timedelta(days=1))
    invalidate_cache(world.instructor_cs)
    assert not has_permission(world.instructor_cs, "grade.enter")


def test_inactive_user_has_no_permissions(world):
    world.registrar.status = "SUSPENDED"
    world.registrar.save()
    invalidate_cache(world.registrar)
    assert not has_permission(world.registrar, "grade.view")


def test_no_self_grant_service_and_db(world):
    with pytest.raises(PermissionDenied):
        grant_role(user=world.sysadmin, role_code="AUDITOR", scope_type=ScopeType.UNIVERSITY,
                   granted_by=world.sysadmin)
    with pytest.raises(IntegrityError), transaction.atomic():
        UserRole.objects.create(user=world.sysadmin, role=Role.objects.get(code="AUDITOR"),
                                scope_type=ScopeType.UNIVERSITY, granted_by=world.sysadmin)


def test_grantable_roles_matrix(world):
    with pytest.raises(PermissionDenied):  # registrar may not create admins
        grant_role(user=world.student, role_code="SYSADMIN", scope_type=ScopeType.UNIVERSITY,
                   granted_by=world.registrar)
    with pytest.raises(ValidationError):  # STUDENT only at UNIVERSITY scope
        grant_role(user=world.student, role_code="STUDENT", scope_type=ScopeType.COURSE,
                   scope_id=world.offering_cs.pk, granted_by=world.registrar)
    # HOD may assign instructors in own department only
    grant_role(user=world.student_other, role_code="INSTRUCTOR", scope_type=ScopeType.COURSE,
               scope_id=world.offering_cs.pk, granted_by=world.hod_cs, via_permission="instructor.assign")
    with pytest.raises(PermissionDenied):
        grant_role(user=world.student_other, role_code="INSTRUCTOR", scope_type=ScopeType.COURSE,
                   scope_id=world.offering_math.pk, granted_by=world.hod_cs, via_permission="instructor.assign")


def test_revoke_ends_access(world):
    grant = UserRole.objects.get(user=world.hod_cs, role__code="HOD")
    revoke_grant(grant, revoked_by=world.sysadmin)
    invalidate_cache(world.hod_cs)
    assert not has_permission(world.hod_cs, "grade.approve")
    assert UserRole.objects.filter(pk=grant.pk).exists()  # history kept


def test_scope_db_constraint(world):
    with pytest.raises(IntegrityError), transaction.atomic():
        UserRole.objects.create(user=world.student, role=Role.objects.get(code="HOD"),
                                scope_type=ScopeType.DEPARTMENT, scope_id=None, granted_by=world.sysadmin)
