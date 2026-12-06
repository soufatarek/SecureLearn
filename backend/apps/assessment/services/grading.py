"""Grade workflow DRAFT -> SUBMITTED -> APPROVED -> PUBLISHED, history, and change requests.

Rules enforced here (the DB CHECKs are the backstop):
* grader != approver (403 sod_violation, audited as DENIED);
* only DRAFT grades are edited; PUBLISHED only change through a decided grade_change_request;
* every score change inserts one insert-only grade_history row with a reason.
"""

from __future__ import annotations

import datetime
from decimal import Decimal

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from apps.academics.models import Enrolment, EnrolmentStatus, RoleInCourse
from apps.assessment.models import (
    Assignment,
    AssessmentType,
    Grade,
    GradeChangeRequest,
    GradeHistory,
    GradeRequestKind,
    GradeRequestStatus,
    GradeStatus,
    Quiz,
)
from apps.audit.services import Outcome, record

from .errors import Conflict, PreconditionFailed, PublishedImmutable, SodViolation

HUNDRED = Decimal("100.00")


# --------------------------------------------------------------------------- score rules
def max_score_for(assessment_type: str, assessment_id, offering) -> Decimal:
    """Upper bound of a score; raises ValidationError if the assessment is not in the offering."""
    if assessment_type == AssessmentType.ASSIGNMENT:
        assignment = Assignment.objects.filter(pk=assessment_id, offering=offering).first()
        if assignment is None:
            raise ValidationError({"assessment_id": ["Assignment not found in this offering."]})
        return assignment.max_score
    if assessment_type == AssessmentType.QUIZ:
        if not Quiz.objects.filter(pk=assessment_id, offering=offering).exists():
            raise ValidationError({"assessment_id": ["Quiz not found in this offering."]})
        return HUNDRED
    if assessment_type == AssessmentType.FINAL:
        if str(assessment_id) != str(offering.pk):
            raise ValidationError({"assessment_id": ["FINAL grades use the offering id."]})
        return HUNDRED
    raise ValidationError({"assessment_type": ["Unknown assessment type."]})


def check_score(score: Decimal, maximum: Decimal, field: str = "score") -> None:
    if score < 0 or score > maximum:
        raise ValidationError({field: [f"Score must be between 0 and {maximum}."]})


def forbid_own_record(user, student_id, *, action: str, object_type: str, object_id, request=None) -> None:
    """Conflict of interest: nobody grades, approves, publishes, marks or decides on their OWN record.

    Reachable when one person is both a student and staff in overlapping scopes (e.g. a PhD student who
    coordinates a department, design section "Roles"). The grader!=approver CHECK cannot catch it.
    """
    if student_id is not None and user is not None and user.pk == student_id:
        record(action, request=request, object_type=object_type, object_id=object_id, outcome=Outcome.DENIED)
        raise SodViolation("You cannot act on your own academic record.")


def resolve_score(assessment_type: str, assessment_id, offering, score, rubric_scores):
    """Returns (score, rubric_scores_to_store). With rubric scores the server derives the total
    (SPEC D19): one value per criterion, each within that criterion's points."""
    if not rubric_scores:
        if score is None:
            raise ValidationError({"score": ["A score is required."]})
        return score, None
    if assessment_type != AssessmentType.ASSIGNMENT:
        raise ValidationError({"rubric_scores": ["Rubric scores apply to assignment grades only."]})
    assignment = Assignment.objects.filter(pk=assessment_id, offering=offering).first()
    rubric = assignment.rubric if assignment else None
    if not rubric:
        raise ValidationError({"rubric_scores": ["This assignment has no rubric."]})
    if len(rubric_scores) != len(rubric):
        raise ValidationError({"rubric_scores": [f"Give exactly {len(rubric)} criterion scores."]})
    values = [Decimal(str(v)) for v in rubric_scores]
    for i, (value, criterion) in enumerate(zip(values, rubric)):
        if value < 0 or value > Decimal(criterion["max_points"]):
            raise ValidationError({"rubric_scores": [f"Criterion {i + 1} must be between 0 and "
                                                     f"{criterion['max_points']}."]})
    total = sum(values, Decimal("0"))
    if score is not None and Decimal(str(score)) != total:
        raise ValidationError({"score": ["The score must equal the sum of the rubric scores (or be omitted)."]})
    return total, [f"{v:.2f}" for v in values]


def _history(grade: Grade, old, new, user, reason: str) -> None:
    GradeHistory.objects.create(grade=grade, old_score=old, new_score=new, changed_by=user, reason=reason)


# --------------------------------------------------------------------------- entry
def enter_grade(*, user, offering, enrolment_id, assessment_type, assessment_id, score: Decimal | None = None,
                rubric_scores=None, request=None) -> Grade:
    enrolment = Enrolment.objects.filter(
        pk=enrolment_id, offering=offering, status=EnrolmentStatus.ACTIVE, role_in_course=RoleInCourse.STUDENT
    ).first()
    if enrolment is None:
        raise ValidationError({"enrolment_id": ["Not an active student enrolment in this offering."]})
    forbid_own_record(user, enrolment.user_id, action="grade.enter", object_type="enrolment",
                      object_id=enrolment.pk, request=request)
    score, rubric_scores = resolve_score(assessment_type, assessment_id, offering, score, rubric_scores)
    check_score(score, max_score_for(assessment_type, assessment_id, offering))
    try:
        with transaction.atomic():
            if Grade.objects.filter(enrolment=enrolment, assessment_type=assessment_type,
                                    assessment_id=assessment_id).exists():
                raise Conflict("A grade already exists for this student and assessment.")
            grade = Grade.objects.create(enrolment=enrolment, assessment_type=assessment_type,
                                         assessment_id=assessment_id, score=score, rubric_scores=rubric_scores,
                                         status=GradeStatus.DRAFT, graded_by=user, version=1)
            _history(grade, None, score, user, "initial entry")
    except IntegrityError:
        raise Conflict("A grade already exists for this student and assessment.") from None
    record("grade.enter", request=request, object_type="grade", object_id=grade.pk)
    return grade


def _lock(grade_id) -> Grade:
    return Grade.objects.select_for_update().select_related("enrolment__offering").get(pk=grade_id)


def _require_status(grade: Grade, expected: str) -> None:
    if grade.status == expected:
        return
    if grade.status == GradeStatus.PUBLISHED:
        raise PublishedImmutable()
    raise Conflict(f"Grade is {grade.status}; expected {expected}.")


@transaction.atomic
def edit_draft(*, user, grade_id, reason: str, expected_version: int | frozenset[int],
               score: Decimal | None = None, rubric_scores=None, request=None) -> Grade:
    """``expected_version`` is required: the version(s) the caller read (an If-Match list may name several)."""
    grade = _lock(grade_id)
    forbid_own_record(user, grade.enrolment.user_id, action="grade.edit", object_type="grade", object_id=grade.pk,
                      request=request)
    # Optimistic concurrency (D35): compared AFTER the row lock (two writers holding the same version cannot
    # both pass) and after the conflict-of-interest check (a refused actor learns nothing about the version).
    # A mismatch changes nothing: no history row, no score change.
    allowed = {expected_version} if isinstance(expected_version, int) else set(expected_version)
    if grade.version not in allowed:
        raise PreconditionFailed()
    _require_status(grade, GradeStatus.DRAFT)
    offering = grade.enrolment.offering
    score, rubric_scores = resolve_score(grade.assessment_type, grade.assessment_id, offering, score, rubric_scores)
    check_score(score, max_score_for(grade.assessment_type, grade.assessment_id, offering))
    old = grade.score
    grade.score = score
    grade.rubric_scores = rubric_scores
    grade.graded_by = user  # whoever last entered the score is the grader for SoD
    grade.version += 1
    grade.save(update_fields=["score", "rubric_scores", "graded_by", "version", "updated_at"])
    _history(grade, old, score, user, reason)
    record("grade.edit", request=request, object_type="grade", object_id=grade.pk)
    return grade


# --------------------------------------------------------------------------- transitions
@transaction.atomic
def submit_grade(*, user, grade_id, request=None) -> Grade:
    grade = _lock(grade_id)
    forbid_own_record(user, grade.enrolment.user_id, action="grade.submit", object_type="grade", object_id=grade.pk,
                      request=request)
    _require_status(grade, GradeStatus.DRAFT)
    grade.status = GradeStatus.SUBMITTED
    grade.version += 1
    grade.save(update_fields=["status", "version", "updated_at"])
    record("grade.submit", request=request, object_type="grade", object_id=grade.pk)
    return grade


@transaction.atomic
def approve_grade(*, user, grade_id, request=None) -> Grade:
    grade = _lock(grade_id)
    forbid_own_record(user, grade.enrolment.user_id, action="grade.approve", object_type="grade", object_id=grade.pk,
                      request=request)
    _require_status(grade, GradeStatus.SUBMITTED)
    if grade.graded_by_id == user.pk:
        record("grade.approve", request=request, object_type="grade", object_id=grade.pk, outcome=Outcome.DENIED)
        raise SodViolation("You cannot approve a grade you entered.")
    grade.status = GradeStatus.APPROVED
    grade.approved_by = user
    grade.version += 1
    grade.save(update_fields=["status", "approved_by", "version", "updated_at"])
    record("grade.approve", request=request, object_type="grade", object_id=grade.pk)
    return grade


@transaction.atomic
def return_grade(*, user, grade_id, reason: str, request=None) -> Grade:
    grade = _lock(grade_id)
    forbid_own_record(user, grade.enrolment.user_id, action="grade.return", object_type="grade", object_id=grade.pk,
                      request=request)
    _require_status(grade, GradeStatus.SUBMITTED)
    if not reason.strip():
        raise ValidationError({"reason": ["A reason is required."]})
    grade.status = GradeStatus.DRAFT
    grade.approved_by = None
    grade.version += 1
    grade.save(update_fields=["status", "approved_by", "version", "updated_at"])
    record("grade.return", request=request, object_type="grade", object_id=grade.pk)
    return grade


@transaction.atomic
def publish_grade(*, user, grade_id, request=None) -> Grade:
    grade = _lock(grade_id)
    forbid_own_record(user, grade.enrolment.user_id, action="grade.publish", object_type="grade", object_id=grade.pk,
                      request=request)
    _require_status(grade, GradeStatus.APPROVED)
    grade.status = GradeStatus.PUBLISHED
    grade.version += 1
    grade.save(update_fields=["status", "version", "updated_at"])  # updated_at = publication time (appeal window)
    record("grade.publish", request=request, object_type="grade", object_id=grade.pk)
    return grade


TRANSITIONS = {
    "submit": submit_grade,
    "approve": approve_grade,
    "publish": publish_grade,
}


# --------------------------------------------------------------------------- change requests
def create_change_request(*, user, grade: Grade, kind: str, reason: str, proposed_score, request=None):
    if grade.status != GradeStatus.PUBLISHED:
        raise Conflict("Only PUBLISHED grades can be appealed or corrected.")
    if kind == GradeRequestKind.APPEAL:
        window = datetime.timedelta(days=settings.GRADE_APPEAL_WINDOW_DAYS)
        if timezone.now() - grade.updated_at > window:
            raise Conflict("The appeal window for this grade has closed.")
        if GradeChangeRequest.objects.filter(grade=grade, kind=kind, status=GradeRequestStatus.OPEN).exists():
            raise Conflict("An appeal for this grade is already open.")
        proposed_score = None  # students request a review; the decider sets the score
    else:
        forbid_own_record(user, grade.enrolment.user_id, action="grade_request.correction",
                          object_type="grade", object_id=grade.pk, request=request)
        if proposed_score is None:
            raise ValidationError({"proposed_score": ["A proposed score is required for a correction."]})
        offering = grade.enrolment.offering
        check_score(proposed_score, max_score_for(grade.assessment_type, grade.assessment_id, offering),
                    "proposed_score")
    obj = GradeChangeRequest.objects.create(grade=grade, kind=kind, requested_by=user, reason=reason,
                                            proposed_score=proposed_score)
    record(f"grade_request.{kind.lower()}", request=request, object_type="grade_request", object_id=obj.pk)
    return obj


@transaction.atomic
def decide_change_request(*, user, request_id, decision: str, note: str, final_score=None, request=None):
    obj = (GradeChangeRequest.objects.select_for_update().select_related("grade__enrolment__offering")
           .get(pk=request_id))
    if obj.status != GradeRequestStatus.OPEN:
        raise Conflict("This request has already been decided.")
    grade = Grade.objects.select_for_update().select_related("enrolment").get(pk=obj.grade_id)
    forbid_own_record(user, grade.enrolment.user_id, action="grade.change", object_type="grade_request",
                      object_id=obj.pk, request=request)
    if user.pk == obj.requested_by_id or user.pk == grade.graded_by_id:
        record("grade.change", request=request, object_type="grade_request", object_id=obj.pk,
               outcome=Outcome.DENIED)
        raise SodViolation("You cannot decide a request on your own work or your own request.")
    now = timezone.now()
    if decision == GradeRequestStatus.APPROVED:
        new_score = final_score if final_score is not None else obj.proposed_score
        if new_score is None:
            raise ValidationError({"final_score": ["A final score is required."]})
        check_score(new_score, max_score_for(grade.assessment_type, grade.assessment_id,
                                             obj.grade.enrolment.offering), "final_score")
        old = grade.score
        grade.score = new_score
        grade.rubric_scores = None  # the decided score supersedes the rubric breakdown (history keeps both)
        grade.version += 1
        grade.save(update_fields=["score", "rubric_scores", "version", "updated_at"])  # status stays PUBLISHED
        _history(grade, old, new_score, user, f"{obj.reason} / {note}")
    obj.status = decision
    obj.decided_by = user
    obj.decided_at = now
    obj.decision_note = note
    obj.save(update_fields=["status", "decided_by", "decided_at", "decision_note", "updated_at"])
    record("grade.change" if decision == GradeRequestStatus.APPROVED else "grade_request.reject",
           request=request, object_type="grade_request", object_id=obj.pk)
    return obj
