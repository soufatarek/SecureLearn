"""SPEC D25: an ACTIVE STUDENT of an offering holds no staff permission on that offering, at any scope.

Unit tests at the rbac decision points (matching_roles / has_permission and scope_q / scope_filter)."""

from decimal import Decimal

import pytest
from django.db.models import Q

from apps.academics.models import CourseOffering, Enrolment
from apps.assessment.models import AssessmentType, Grade
from apps.delivery.models import Announcement
from apps.rbac.models import ScopeType
from apps.rbac.services import (
    blocked_by_student_rule,
    grant_role,
    has_permission,
    invalidate_cache,
    is_staff_permission,
    matching_roles,
    scope_filter,
    scope_q,
    student_offering_ids,
    target_for,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def coordinator(world):
    """world.student studies CS101-A and MATH, and coordinates the CS department as INSTRUCTOR."""
    grant_role(user=world.student, role_code="INSTRUCTOR", scope_type=ScopeType.DEPARTMENT,
               scope_id=world.dept_cs.pk, granted_by=world.registrar)
    return world.student


@pytest.fixture
def cs_b(world):
    return CourseOffering.objects.create(course=world.course_cs, term=world.term, section="B", status="OPEN")


def _grade(world, offering, user):
    enr, _ = Enrolment.objects.get_or_create(user=user, offering=offering)
    return Grade.objects.create(enrolment=enr, assessment_type=AssessmentType.FINAL, assessment_id=offering.pk,
                                score=Decimal("50"), graded_by=world.instructor_cs)


def test_staff_permission_classification():
    for code in ("grade.view", "grade.enter", "content.view", "attendance.manage", "forum.moderate",
                 "enrolment.manage", "offering.manage", "announcement.manage_public", "grade_request.create"):
        assert is_staff_permission(code), code
    for code in ("grade.view_own", "content.view_enrolled", "forum.post_enrolled", "attendance.view_own",
                 "grade_request.create_own", "grade_request.view_own", "message.send"):
        assert not is_staff_permission(code), code


def test_has_permission_denies_staff_codes_on_own_offering_only(world, coordinator, cs_b):
    own, other = target_for(world.offering_cs), target_for(cs_b)
    for perm in ("grade.enter", "grade.view", "content.view", "attendance.manage", "forum.moderate"):
        assert not has_permission(coordinator, perm, own), perm
        assert matching_roles(coordinator, perm, own) == set()
        assert has_permission(coordinator, perm, other), perm
        assert has_permission(coordinator, perm), perm  # "anywhere": still holds it somewhere
    assert has_permission(coordinator, "content.view_enrolled", own)  # student twin untouched
    assert has_permission(coordinator, "grade.view_own", own)
    assert has_permission(world.instructor_cs, "grade.enter", own)  # non-students unaffected


def test_scope_filter_drops_own_offering_rows(world, coordinator, cs_b):
    own_row = _grade(world, world.offering_cs, world.student_other)
    other_row = _grade(world, cs_b, world.student_other)
    rows = set(scope_filter(coordinator, Grade.objects.all(), "grade.view").values_list("pk", flat=True))
    assert rows == {other_row.pk}
    mine = _grade(world, world.offering_cs, world.student)
    own_view = set(scope_filter(coordinator, Grade.objects.all(), ("grade.view", "grade.view_own"))
                   .values_list("pk", flat=True))
    assert own_view == {other_row.pk, mine.pk} and own_row.pk not in own_view


def test_university_scope_grants_obey_the_rule(world):
    Enrolment.objects.create(user=world.registrar, offering=world.offering_cs)
    invalidate_cache(world.registrar)
    assert not has_permission(world.registrar, "enrolment.manage", target_for(world.offering_cs))
    assert has_permission(world.registrar, "enrolment.manage", target_for(world.offering_math))
    offerings = set(scope_filter(world.registrar, CourseOffering.objects.all(), "offering.manage")
                    .values_list("pk", flat=True))
    assert world.offering_math.pk in offerings and world.offering_cs.pk not in offerings
    rosters = scope_filter(world.registrar, Enrolment.objects.all(), "enrolment.view")
    assert not rosters.filter(offering=world.offering_cs).exists()
    assert rosters.filter(offering=world.offering_math).exists()


def test_null_offering_rows_are_not_excluded(world):
    Enrolment.objects.create(user=world.sysadmin, offering=world.offering_cs)
    public = Announcement.objects.create(offering=None, author=world.sysadmin, body_sanitised="public")
    course = Announcement.objects.create(offering=world.offering_cs, author=world.hod_cs, body_sanitised="course")
    rows = set(scope_filter(world.sysadmin, Announcement.objects.all(), "announcement.manage_public")
               .values_list("pk", flat=True))
    assert public.pk in rows and course.pk not in rows


def test_non_students_get_the_unchanged_query(world):
    assert student_offering_ids(world.hod_cs) == frozenset()
    assert scope_q(world.hod_cs, Grade, "grade.view") == Q(
        enrolment__offering__course__department_id=world.dept_cs.pk)
    assert scope_q(world.registrar, Grade, "grade.view") == Q()


def test_student_offering_ids_cached_and_invalidated(world, coordinator, cs_b, django_assert_num_queries):
    invalidate_cache(coordinator)
    assert student_offering_ids(coordinator) == {world.offering_cs.pk, world.offering_math.pk}
    with django_assert_num_queries(0):
        student_offering_ids(coordinator)
    Enrolment.objects.create(user=coordinator, offering=cs_b)
    invalidate_cache(coordinator)
    assert cs_b.pk in student_offering_ids(coordinator)
    assert not has_permission(coordinator, "grade.enter", target_for(cs_b))


def test_blocked_by_student_rule_only_reports_rows_the_rule_hides(world, coordinator, cs_b):
    own_row = Grade.objects.filter(pk=_grade(world, world.offering_cs, world.student_other).pk)
    other_row = Grade.objects.filter(pk=_grade(world, cs_b, world.student_other).pk)
    assert blocked_by_student_rule(coordinator, own_row, "grade.enter")
    assert not blocked_by_student_rule(coordinator, other_row, "grade.enter")  # reachable: no block
    assert not blocked_by_student_rule(world.instructor_math, own_row, "grade.enter")  # out of scope anyway
    math_row = Grade.objects.filter(pk=_grade(world, world.offering_math, world.student_other).pk)
    assert not blocked_by_student_rule(coordinator, math_row, "grade.enter")  # CS grant never reached MATH
