"""Quiz attempts: server-enforced timer, answer validation and auto-marking.

answers_json layout: {question_id: answer, ..., "_marks": {question_id: 0|1}}.
"_marks" holds manual marks for SHORT/ESSAY; clients can never write it because only keys that
are question ids of the quiz are accepted from them.
"""

from __future__ import annotations

import datetime
import uuid
from decimal import Decimal

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from apps.academics.models import OfferingStatus
from apps.assessment.models import Question, QuestionType, QuizAttempt
from apps.audit.services import record

from .errors import Conflict

MARKS_KEY = "_marks"
MAX_SHORT = 1000
MAX_ESSAY = 20_000


def deadline_for(attempt: QuizAttempt, quiz) -> datetime.datetime:
    return attempt.started_at + datetime.timedelta(minutes=quiz.time_limit)


def grace() -> datetime.timedelta:
    return datetime.timedelta(seconds=settings.QUIZ_SUBMIT_GRACE_SECONDS)


def _clean_one(question: Question, value):
    qtype = question.type
    if value is None:
        return None
    if qtype == QuestionType.MCQ:
        items = value if isinstance(value, list) else [value]
        size = len(question.options or [])
        out = set()
        for item in items:
            if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item < size:
                raise ValueError
            out.add(item)
        return sorted(out)
    if qtype == QuestionType.TRUE_FALSE:
        if not isinstance(value, bool):
            raise ValueError
        return value
    limit = MAX_SHORT if qtype == QuestionType.SHORT else MAX_ESSAY
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError
    return value  # plain text; rendered as text, never as HTML


def clean_answers(questions: list[Question], raw) -> dict:
    """Validate a client-supplied {question_id: answer} mapping. Unknown ids are rejected."""
    if not isinstance(raw, dict):
        raise ValidationError({"answers": ["Expected an object of question ids to answers."]})
    by_id = {str(q.pk): q for q in questions}
    cleaned: dict = {}
    for key, value in raw.items():
        question = by_id.get(str(key))
        if question is None:
            raise ValidationError({"answers": ["Unknown question id."]})
        try:
            cleaned[str(question.pk)] = _clean_one(question, value)
        except ValueError:
            raise ValidationError({"answers": [f"Invalid answer for question {question.pk}."]}) from None
    return cleaned


def _mark_one(question: Question, answer) -> int | None:
    """1/0 for auto-markable answers, None for ESSAY (needs a human)."""
    key = question.answer_key
    if question.type == QuestionType.ESSAY:
        return None
    if answer is None or not isinstance(key, dict):
        return 0
    if question.type == QuestionType.MCQ:
        return int(set(answer) == set(key.get("correct", [])))
    if question.type == QuestionType.TRUE_FALSE:
        return int(isinstance(answer, bool) and answer == key.get("correct"))
    case = bool(key.get("case_sensitive", False))
    given = answer.strip()
    accepted = [str(a).strip() for a in key.get("accepted", [])]
    if not case:
        given = given.lower()
        accepted = [a.lower() for a in accepted]
    return int(given in accepted)


def compute_score(questions: list[Question], answers_json: dict) -> Decimal | None:
    """Percentage of questions correct (equal weights). None while any ESSAY is unmarked."""
    if not questions:
        return Decimal("0.00")
    marks = answers_json.get(MARKS_KEY) or {}
    correct = 0
    for q in questions:
        qid = str(q.pk)
        value = marks[qid] if qid in marks else _mark_one(q, answers_json.get(qid))
        if value is None:
            return None
        correct += int(value)
    return (Decimal(correct) * 100 / Decimal(len(questions))).quantize(Decimal("0.01"))


def visible_answers(answers_json: dict) -> dict:
    return {k: v for k, v in (answers_json or {}).items() if k != MARKS_KEY}


def start_attempt(*, user, quiz, request=None) -> QuizAttempt:
    if quiz.offering.status != OfferingStatus.OPEN:
        raise Conflict("This course offering is not open.")
    if not quiz.questions.exists():
        raise Conflict("This quiz has no questions yet.")
    try:
        with transaction.atomic():
            if QuizAttempt.objects.filter(quiz=quiz, student=user).exists():
                raise Conflict("You have already started this quiz.")
            attempt = QuizAttempt.objects.create(quiz=quiz, student=user, started_at=timezone.now(), answers_json={})
    except IntegrityError:
        raise Conflict("You have already started this quiz.") from None
    record("quiz.attempt.start", request=request, object_type="quiz_attempt", object_id=attempt.pk)
    return attempt


def finalise(attempt: QuizAttempt, questions: list[Question], at) -> None:
    attempt.submitted_at = at
    attempt.score = compute_score(questions, attempt.answers_json or {})
    attempt.save(update_fields=["submitted_at", "score", "updated_at"])


def expire_if_needed(attempt: QuizAttempt, quiz, questions, now) -> bool:
    """Finalise an unsubmitted attempt whose deadline and grace have passed, using the answers
    already saved (late answers are discarded). Returns True if it was finalised here."""
    if attempt.submitted_at is not None:
        return False
    deadline = deadline_for(attempt, quiz)
    if now > deadline + grace():
        finalise(attempt, questions, deadline)
        record("quiz.attempt.expire", object_type="quiz_attempt", object_id=attempt.pk, actor=attempt.student)
        return True
    return False


def save_answers(attempt: QuizAttempt, questions, raw) -> None:
    cleaned = clean_answers(questions, raw)
    merged = dict(attempt.answers_json or {})
    for key, value in cleaned.items():
        if value is None:
            merged.pop(key, None)
        else:
            merged[key] = value
    attempt.answers_json = merged
    attempt.save(update_fields=["answers_json", "updated_at"])


def apply_marks(*, attempt: QuizAttempt, questions: list[Question], raw, request=None) -> QuizAttempt:
    from .grading import forbid_own_record  # local import: grading imports this module's helpers

    forbid_own_record(request.user if request is not None else None, attempt.student_id, action="quiz.attempt.mark",
                      object_type="quiz_attempt", object_id=attempt.pk, request=request)
    if attempt.submitted_at is None:
        raise Conflict("The attempt has not been submitted yet.")
    if not isinstance(raw, dict) or not raw:
        raise ValidationError({"marks": ["Expected an object of question ids to 0 or 1."]})
    manual = {str(q.pk) for q in questions if q.type in (QuestionType.SHORT, QuestionType.ESSAY)}
    marks = dict((attempt.answers_json or {}).get(MARKS_KEY) or {})
    for key, value in raw.items():
        try:
            qid = str(uuid.UUID(str(key)))
        except ValueError:
            raise ValidationError({"marks": ["Invalid question id."]}) from None
        if qid not in manual:
            raise ValidationError({"marks": ["Only SHORT and ESSAY questions of this quiz can be marked."]})
        if isinstance(value, bool) or value not in (0, 1):
            raise ValidationError({"marks": ["Marks must be 0 or 1."]})
        marks[qid] = int(value)
    answers = dict(attempt.answers_json or {})
    answers[MARKS_KEY] = marks
    attempt.answers_json = answers
    attempt.score = compute_score(questions, answers)
    attempt.save(update_fields=["answers_json", "score", "updated_at"])
    record("quiz_attempt.mark", request=request, object_type="quiz_attempt", object_id=attempt.pk)
    return attempt
