"""Typed online submissions. Time comes from the server clock only (R-TIME)."""

from __future__ import annotations

from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError

from apps.academics.models import Enrolment, EnrolmentStatus, OfferingStatus, RoleInCourse
from apps.assessment.models import AssessmentType, Grade, Submission
from apps.audit.services import record
from apps.core.sanitiser import PROFILE_RICH, sanitise_html

from .errors import Conflict

MAX_ANSWER_CHARS = 200_000


def submit_answer(*, user, assignment, answer_html: str, request=None) -> tuple[Submission, bool]:
    """Create or replace the student's single submission. Returns (submission, created)."""
    now = timezone.now()
    offering = assignment.offering
    enrolment = Enrolment.objects.filter(
        user=user, offering=offering, status=EnrolmentStatus.ACTIVE, role_in_course=RoleInCourse.STUDENT
    ).first()
    if enrolment is None:
        raise PermissionDenied()
    if offering.status != OfferingStatus.OPEN:
        raise Conflict("This course offering is not open for submissions.")
    clean = sanitise_html(answer_html, PROFILE_RICH)
    if not clean.strip():
        raise ValidationError({"answer_html": ["The answer is empty."]})
    if len(clean) > MAX_ANSWER_CHARS:
        raise ValidationError({"answer_html": [f"The answer is longer than {MAX_ANSWER_CHARS} characters."]})
    if Grade.objects.filter(enrolment=enrolment, assessment_type=AssessmentType.ASSIGNMENT,
                            assessment_id=assignment.pk).exists():
        raise Conflict("This assignment has been graded; the submission is locked.")
    try:
        with transaction.atomic():
            sub = Submission.objects.select_for_update().filter(assignment=assignment, student=user).first()
            if sub is None:
                sub = Submission.objects.create(
                    assignment=assignment, student=user, answer_html_sanitised=clean,
                    submitted_at=now, is_late=now > assignment.due_at,
                )
                created = True
            else:
                if now > assignment.due_at:
                    raise Conflict("The deadline has passed; the submission can no longer be replaced.")
                sub.answer_html_sanitised = clean
                sub.submitted_at = now
                sub.is_late = False
                sub.similarity_score = None  # stale after an edit
                sub.save()
                created = False
    except IntegrityError:  # concurrent first submission
        raise Conflict("A submission already exists; retry.") from None
    record("submission.create" if created else "submission.update", request=request,
           object_type="submission", object_id=sub.pk)
    return sub, created
