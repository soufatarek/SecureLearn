from decimal import Decimal

import pytest

from apps.academics.models import Enrolment
from apps.assessment.models import AssessmentType, Grade
from apps.audit.models import AuditLog, Outcome

pytestmark = [pytest.mark.django_db, pytest.mark.urls("apps.core.tests.urls")]


@pytest.fixture
def grades(world):
    def make(student, offering, grader):
        return Grade.objects.create(
            enrolment=Enrolment.objects.get(user=student, offering=offering),
            assessment_type=AssessmentType.FINAL, assessment_id=offering.pk, score=Decimal("55.00"),
            graded_by=grader,
        )

    return {
        "cs": make(world.student, world.offering_cs, world.instructor_cs),
        "math": make(world.student, world.offering_math, world.instructor_math),
        "other": make(world.student_other, world.offering_math, world.instructor_math),
    }


def test_anonymous_gets_401(api_client, world):
    assert api_client.get("/probe/grades/").status_code == 401


def test_undeclared_view_is_denied_and_audited(client_for, world):
    response = client_for(world.sysadmin).get("/probe/undeclared/")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "permission_denied"
    assert AuditLog.objects.filter(action="authz.denied.undeclared", outcome=Outcome.DENIED,
                                   actor=world.sysadmin).exists()


def test_role_without_permission_is_denied(client_for, world, grades):
    assert client_for(world.auditor).get("/probe/grades/").status_code == 403


def test_list_is_scope_filtered(client_for, world, grades):
    ids = {g["id"] for g in client_for(world.instructor_cs).get("/probe/grades/").json()["results"]}
    assert ids == {str(grades["cs"].pk)}


def test_out_of_scope_detail_is_404_not_403(client_for, world, grades):
    client = client_for(world.instructor_cs)
    assert client.get(f"/probe/grades/{grades['math'].pk}/").status_code == 404
    assert client.get(f"/probe/grades/{grades['cs'].pk}/").status_code == 200


def test_student_sees_only_own(client_for, world, grades):
    ids = {g["id"] for g in client_for(world.student_other).get("/probe/grades/").json()["results"]}
    assert ids == {str(grades["other"].pk)}


def test_staff_without_mfa_blocked_except_enrolment(client_for, world, grades, settings):
    settings.MFA_REQUIRED_FOR_STAFF = True
    client = client_for(world.instructor_cs)
    response = client.get("/probe/grades/")
    assert response.status_code == 403 and response.json()["error"]["code"] == "mfa_required"
    # SELF (IsActiveUser) is refused too unless the view opts in with mfa_enrolment_allowed (SPEC 8.1);
    # the opted-in enrolment endpoints are covered by apps/accounts/tests/test_api_mfa_gate.py.
    response = client.get("/probe/self/")
    assert response.status_code == 403 and response.json()["error"]["code"] == "mfa_required"
    assert AuditLog.objects.filter(action="authz.denied.mfa_required", actor=world.instructor_cs,
                                   object_type="SelfView", outcome=Outcome.DENIED).exists()
    assert client_for(world.student).get("/probe/grades/").status_code == 200  # students exempt
    assert client_for(world.student).get("/probe/self/").status_code == 200
    world.instructor_cs.mfa_enabled = True
    world.instructor_cs.save()
    assert client_for(world.instructor_cs).get("/probe/grades/").status_code == 200
    assert client_for(world.instructor_cs).get("/probe/self/").status_code == 200


def test_self_endpoint(client_for, api_client, world):
    assert client_for(world.auditor).get("/probe/self/").json()["id"] == str(world.auditor.pk)
    assert api_client.get("/probe/self/").status_code == 401
