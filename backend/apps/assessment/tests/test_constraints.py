"""Database-level business rules (foundation-owned; WP5 adds its own test modules)."""

from decimal import Decimal

import pytest
from django.db import IntegrityError, transaction

from apps.academics.models import Enrolment
from apps.assessment.models import AssessmentType, Grade, GradeHistory, GradeStatus

pytestmark = pytest.mark.django_db


@pytest.fixture
def grade(world):
    return Grade.objects.create(
        enrolment=Enrolment.objects.get(user=world.student, offering=world.offering_cs),
        assessment_type=AssessmentType.FINAL, assessment_id=world.offering_cs.pk,
        score=Decimal("60.00"), graded_by=world.instructor_cs,
    )


def test_grader_cannot_approve_own_grade(grade, world):
    grade.status = GradeStatus.APPROVED
    grade.approved_by = world.instructor_cs
    with pytest.raises(IntegrityError), transaction.atomic():
        grade.save()


def test_approved_requires_approver(grade):
    grade.status = GradeStatus.APPROVED
    with pytest.raises(IntegrityError), transaction.atomic():
        grade.save()


def test_valid_approval(grade, world):
    grade.status = GradeStatus.APPROVED
    grade.approved_by = world.hod_cs
    grade.save()
    assert Grade.objects.get(pk=grade.pk).status == GradeStatus.APPROVED


def test_one_grade_per_assessment(grade):
    with pytest.raises(IntegrityError), transaction.atomic():
        Grade.objects.create(enrolment=grade.enrolment, assessment_type=grade.assessment_type,
                             assessment_id=grade.assessment_id, score=1, graded_by=grade.graded_by)


def test_negative_score_rejected(grade):
    with pytest.raises(IntegrityError), transaction.atomic():
        Grade.objects.filter(pk=grade.pk).update(score=Decimal("-1"))


def test_grade_history_reason_required_and_insert_only(grade, world):
    with pytest.raises(IntegrityError), transaction.atomic():
        GradeHistory.objects.create(grade=grade, old_score=1, new_score=2, changed_by=world.instructor_cs,
                                    reason="")
    h = GradeHistory.objects.create(grade=grade, old_score=1, new_score=2, changed_by=world.instructor_cs,
                                    reason="marking error")
    with pytest.raises(PermissionError):
        h.save()
