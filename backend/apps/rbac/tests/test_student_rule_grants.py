"""SPEC D25 on the grant-management API: an ACTIVE STUDENT of an offering never sees or confirms the
COURSE-scope grants on it, even when they hold role.view / role.review at DEPARTMENT scope.
Also pins the staff/student permission classification."""

import pytest

from apps.academics.models import Enrolment
from apps.rbac import catalogue
from apps.rbac.models import ScopeType, UserRole
from apps.rbac.services import grant_role, is_staff_permission

pytestmark = pytest.mark.django_db
API = "/api/v1"

NON_STAFF_PERMISSIONS = {
    "announcement.view_enrolled", "assignment.view_enrolled", "attendance.view_own", "certificate.view_own",
    "content.view_enrolled", "enrolment.view_own", "forum.post_enrolled", "forum.view_enrolled", "grade.view_own",
    "grade_request.create_own", "grade_request.view_own", "message.send", "quiz.attempt_own",
    "quiz.view_enrolled", "quiz_attempt.view_own", "submission.create_own", "submission.view_own",
    "transcript.view_own",
}


def _instructor_grant(world):
    return UserRole.objects.get(user=world.instructor_cs, scope_type=ScopeType.COURSE, scope_id=world.offering_cs.pk)


def test_hod_student_cannot_list_or_confirm_grants_on_own_offering(world, client_for):
    grant_role(user=world.hod_cs, role_code="STUDENT", scope_type=ScopeType.UNIVERSITY, granted_by=world.registrar)
    Enrolment.objects.create(user=world.hod_cs, offering=world.offering_cs)
    g = _instructor_grant(world)
    keep = UserRole.objects.get(user=world.hod_cs, scope_type=ScopeType.DEPARTMENT)  # must survive (no over-exclusion)
    c = client_for(world.hod_cs)
    for url in (f"{API}/rbac/access-review/?page_size=200", f"{API}/rbac/grants/?page_size=200"):
        res = c.get(url)
        assert res.status_code == 200, url
        assert str(g.pk) not in res.content.decode(), url
        assert str(keep.pk) in res.content.decode(), url
    res = c.post(f"{API}/rbac/access-review/{g.pk}/confirm/", {}, format="json")
    assert res.status_code == 404, res.content


def test_hod_who_is_not_a_student_still_sees_and_confirms(world, client_for):
    g = _instructor_grant(world)
    c = client_for(world.hod_cs)
    for url in (f"{API}/rbac/access-review/?page_size=200", f"{API}/rbac/grants/?page_size=200"):
        res = c.get(url)
        assert res.status_code == 200, url
        assert str(g.pk) in res.content.decode(), url
    res = c.post(f"{API}/rbac/access-review/{g.pk}/confirm/", {}, format="json")
    assert res.status_code == 200, res.content


def test_staff_permission_classification_is_pinned():
    non_staff = {code for code in catalogue.PERMISSIONS if not is_staff_permission(code)}
    assert non_staff == NON_STAFF_PERMISSIONS
