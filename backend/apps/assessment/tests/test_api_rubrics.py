"""Rubrics (SPEC D19, extension E5): JSONB rubric on assignments, per-criterion scores on grades."""

from decimal import Decimal

import pytest
from django.utils import timezone

from apps.academics.models import Enrolment
from apps.assessment.models import Assignment, Grade

pytestmark = pytest.mark.django_db
API = "/api/v1/assessment"
RUBRIC = [{"criterion": "Correctness", "max_points": "6"}, {"criterion": "Style", "max_points": "4"}]


@pytest.fixture
def assignment(world, client_for):
    res = client_for(world.instructor_cs).post(f"{API}/offerings/{world.offering_cs.pk}/assignments/", {
        "title": "Rubric task", "instructions": "Do it", "due_at": timezone.now().isoformat(),
        "max_score": "10", "rubric": RUBRIC})
    assert res.status_code == 201, res.json()
    return Assignment.objects.get(pk=res.json()["id"])


def _enter(client, world, assignment, **body):
    return client.post(f"{API}/offerings/{world.offering_cs.pk}/grades/", {
        "enrolment_id": str(Enrolment.objects.get(user=world.student, offering=world.offering_cs).pk),
        "assessment_type": "ASSIGNMENT", "assessment_id": str(assignment.pk), **body})


def test_rubric_stored_and_visible_to_enrolled_student(world, client_for, assignment):
    assert assignment.rubric == [{"criterion": "Correctness", "max_points": "6.00"},
                                 {"criterion": "Style", "max_points": "4.00"}]
    res = client_for(world.student).get(f"{API}/assignments/{assignment.pk}/")
    assert res.status_code == 200 and len(res.json()["rubric"]) == 2


def test_rubric_points_must_sum_to_max_score(world, client_for):
    res = client_for(world.instructor_cs).post(f"{API}/offerings/{world.offering_cs.pk}/assignments/", {
        "title": "Bad", "instructions": "x", "due_at": timezone.now().isoformat(), "max_score": "20",
        "rubric": RUBRIC})
    assert res.status_code == 400 and "rubric" in res.json()["error"]["fields"]


def test_score_derived_from_rubric(world, client_for, assignment):
    res = _enter(client_for(world.instructor_cs), world, assignment, rubric_scores=["5.5", "3"])
    assert res.status_code == 201, res.json()
    body = res.json()
    assert body["score"] == "8.50" and body["rubric_scores"] == ["5.50", "3.00"]


@pytest.mark.parametrize("extra", [
    {"rubric_scores": ["7", "3"]},          # criterion over its points
    {"rubric_scores": ["5"]},               # wrong count
    {"rubric_scores": ["5", "3"], "score": "9"},  # inconsistent total
])
def test_invalid_rubric_scores_rejected(world, client_for, assignment, extra):
    assert _enter(client_for(world.instructor_cs), world, assignment, **extra).status_code == 400
    assert not Grade.objects.exists()


def test_rubric_frozen_once_graded(world, client_for, assignment):
    c = client_for(world.instructor_cs)
    assert _enter(c, world, assignment, score="7").status_code == 201
    res = c.patch(f"{API}/assignments/{assignment.pk}/", {
        "rubric": [{"criterion": "All", "max_points": "10"}]})
    assert res.status_code == 409
    assignment.refresh_from_db()
    assert len(assignment.rubric) == 2


def test_edit_draft_with_rubric(world, client_for, assignment):
    c = client_for(world.instructor_cs)
    grade_id = _enter(c, world, assignment, rubric_scores=["1", "1"]).json()["id"]
    etag = c.get(f"{API}/grades/{grade_id}/")["ETag"]
    res = c.patch(f"{API}/grades/{grade_id}/", {"rubric_scores": ["6", "4"], "reason": "remarked"},
                  HTTP_IF_MATCH=etag)
    assert res.status_code == 200 and res.json()["score"] == "10.00"
    assert Grade.objects.get(pk=grade_id).score == Decimal("10.00")
