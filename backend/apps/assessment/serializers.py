"""Serializers for assessment. Explicit field lists only (R-SERIALIZER).

``answer_key`` is write-only on QuestionSerializer and appears in no other serializer
(a test iterates every serializer in this module to prove it).
"""

from __future__ import annotations

from decimal import Decimal

from rest_framework import serializers
from apps.core.serializers import StrictModelSerializer, StrictSerializer

from apps.assessment.models import (
    Assignment,
    AssessmentType,
    Grade,
    GradeChangeRequest,
    GradeHistory,
    GradeRequestKind,
    GradeRequestStatus,
    Question,
    QuestionType,
    Quiz,
    QuizAttempt,
    Submission,
    SubmissionFile,
)

from .services.quiz import visible_answers, MARKS_KEY

SCORE = {"max_digits": 5, "decimal_places": 2}


# --------------------------------------------------------------------------- assignments
MAX_RUBRIC_CRITERIA = 20


class RubricCriterionSerializer(StrictSerializer):
    criterion = serializers.CharField(max_length=200, trim_whitespace=True)  # plain text, rendered as text
    max_points = serializers.DecimalField(min_value=Decimal("0.01"), **SCORE)


class AssignmentSerializer(StrictModelSerializer):
    title = serializers.CharField(max_length=300)
    instructions = serializers.CharField(max_length=20_000)
    max_score = serializers.DecimalField(min_value=Decimal("0.01"), **SCORE)
    rubric = RubricCriterionSerializer(many=True, required=False, allow_null=True,
                                       max_length=MAX_RUBRIC_CRITERIA, allow_empty=False)

    class Meta:
        model = Assignment
        fields = ["id", "offering", "title", "instructions", "due_at", "max_score", "rubric", "created_at",
                  "updated_at"]
        read_only_fields = ["id", "offering", "created_at", "updated_at"]

    def validate(self, attrs):
        rubric = attrs["rubric"] if "rubric" in attrs else getattr(self.instance, "rubric", None)
        max_score = attrs.get("max_score", getattr(self.instance, "max_score", None))
        if rubric:
            total = sum(Decimal(str(c["max_points"])) for c in rubric)
            if max_score is not None and total != Decimal(str(max_score)):
                raise serializers.ValidationError({"rubric": [f"Criterion points must add up to the maximum score "
                                                              f"({max_score}); they add up to {total}."]})
        if "rubric" in attrs and attrs["rubric"] is not None:  # store JSON-safe strings
            attrs["rubric"] = [{"criterion": c["criterion"], "max_points": f"{Decimal(str(c['max_points'])):.2f}"}
                               for c in attrs["rubric"]]
        return attrs


class SubmissionInputSerializer(StrictSerializer):
    answer_html = serializers.CharField(max_length=400_000)


class OwnSubmissionSerializer(StrictModelSerializer):
    """What a student sees of their own submission (no similarity score)."""

    class Meta:
        model = Submission
        fields = ["id", "assignment", "answer_html_sanitised", "submitted_at", "is_late"]
        read_only_fields = fields


class SubmissionSerializer(StrictModelSerializer):
    student_name = serializers.CharField(source="student.full_name", read_only=True)

    class Meta:
        model = Submission
        fields = ["id", "assignment", "student", "student_name", "answer_html_sanitised", "submitted_at",
                  "is_late", "similarity_score"]
        read_only_fields = fields


# --------------------------------------------------------------------------- quizzes
class QuizSerializer(StrictModelSerializer):
    title = serializers.CharField(max_length=300)
    time_limit = serializers.IntegerField(min_value=1, max_value=600)

    class Meta:
        model = Quiz
        fields = ["id", "offering", "title", "time_limit", "created_at", "updated_at"]
        read_only_fields = ["id", "offering", "created_at", "updated_at"]


def _validate_key(qtype: str, options, key):
    """Return the normalised answer key for ``qtype`` or raise ValidationError."""
    err = serializers.ValidationError
    if qtype == QuestionType.ESSAY:
        if key is None:
            return None
        if not isinstance(key, dict) or not isinstance(key.get("guidance", ""), str) or len(key.get("guidance", "")) > 5000:
            raise err({"answer_key": ['ESSAY key must be null or {"guidance": text}.']})
        return {"guidance": key.get("guidance", "")}
    if not isinstance(key, dict):
        raise err({"answer_key": ["An answer key object is required."]})
    if qtype == QuestionType.MCQ:
        correct = key.get("correct")
        size = len(options or [])
        if (not isinstance(correct, list) or not correct
                or any(isinstance(c, bool) or not isinstance(c, int) or not 0 <= c < size for c in correct)):
            raise err({"answer_key": ['MCQ key must be {"correct": [option indexes]}.']})
        return {"correct": sorted(set(correct))}
    if qtype == QuestionType.TRUE_FALSE:
        if not isinstance(key.get("correct"), bool):
            raise err({"answer_key": ['TRUE_FALSE key must be {"correct": true|false}.']})
        return {"correct": key["correct"]}
    accepted = key.get("accepted")  # SHORT
    if (not isinstance(accepted, list) or not 1 <= len(accepted) <= 20
            or any(not isinstance(a, str) or not a.strip() or len(a) > 200 for a in accepted)):
        raise err({"answer_key": ['SHORT key must be {"accepted": [1-20 strings]}.']})
    return {"accepted": accepted, "case_sensitive": bool(key.get("case_sensitive", False))}


class QuestionSerializer(StrictModelSerializer):
    """Staff view of a question. The key can be written, never read (D12)."""

    body = serializers.CharField(max_length=5000)
    answer_key = serializers.JSONField(write_only=True, required=False, allow_null=True)
    has_answer_key = serializers.SerializerMethodField()

    class Meta:
        model = Question
        fields = ["id", "quiz", "type", "body", "options", "answer_key", "has_answer_key", "created_at"]
        read_only_fields = ["id", "quiz", "created_at"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance is not None:
            self.fields["type"].read_only = True  # the type of an existing question never changes

    def get_has_answer_key(self, obj) -> bool:
        return obj.answer_key is not None

    def validate(self, attrs):
        inst = self.instance
        qtype = attrs.get("type", inst.type if inst else None)
        options = attrs.get("options", inst.options if inst else None)
        if qtype == QuestionType.MCQ:
            if (not isinstance(options, list) or not 2 <= len(options) <= 10
                    or any(not isinstance(o, str) or not o.strip() or len(o) > 500 for o in options)):
                raise serializers.ValidationError({"options": ["MCQ needs 2-10 non-empty text options."]})
        elif options is not None:
            raise serializers.ValidationError({"options": ["Only MCQ questions have options."]})
        if "answer_key" in attrs:
            attrs["answer_key"] = _validate_key(qtype, options, attrs["answer_key"])
        elif inst is None:
            attrs["answer_key"] = _validate_key(qtype, options, None)
        elif qtype == QuestionType.MCQ and "options" in attrs:
            _validate_key(qtype, options, inst.answer_key)  # existing key must still fit the options
        return attrs


class StudentQuestionSerializer(StrictModelSerializer):
    """What a student sees while attempting: never any key or guidance."""

    class Meta:
        model = Question
        fields = ["id", "type", "body", "options"]
        read_only_fields = fields


class OwnAttemptSerializer(StrictModelSerializer):
    answers = serializers.SerializerMethodField()

    class Meta:
        model = QuizAttempt
        fields = ["id", "quiz", "started_at", "submitted_at", "score", "answers"]
        read_only_fields = fields

    def get_answers(self, obj):
        return visible_answers(obj.answers_json)


class StaffAttemptSerializer(StrictModelSerializer):
    student_name = serializers.CharField(source="student.full_name", read_only=True)
    answers = serializers.SerializerMethodField()
    marks = serializers.SerializerMethodField()

    class Meta:
        model = QuizAttempt
        fields = ["id", "quiz", "student", "student_name", "started_at", "submitted_at", "score", "answers", "marks"]
        read_only_fields = fields

    def get_answers(self, obj):
        return visible_answers(obj.answers_json)

    def get_marks(self, obj):
        return (obj.answers_json or {}).get(MARKS_KEY) or {}


class AnswersInputSerializer(StrictSerializer):
    answers = serializers.DictField(required=True)


class SubmitAttemptInputSerializer(StrictSerializer):
    answers = serializers.DictField(required=False)


# --------------------------------------------------------------------------- grades
class GradeSerializer(StrictModelSerializer):
    """Staff/HoD view of a grade. Scores are changed only by workflow endpoints."""

    student_id = serializers.UUIDField(source="enrolment.user_id", read_only=True)
    student_name = serializers.CharField(source="enrolment.user.full_name", read_only=True)
    offering_id = serializers.UUIDField(source="enrolment.offering_id", read_only=True)
    course_code = serializers.CharField(source="enrolment.offering.course.code", read_only=True)
    assessment_title = serializers.SerializerMethodField()

    class Meta:
        model = Grade
        fields = ["id", "enrolment", "student_id", "student_name", "offering_id", "course_code",
                  "assessment_type", "assessment_id", "assessment_title", "score", "rubric_scores", "status",
                  "graded_by", "approved_by", "version", "updated_at"]
        read_only_fields = fields

    def get_assessment_title(self, obj):
        titles = self.context.get("titles") or {}
        if obj.assessment_type == AssessmentType.FINAL:
            return "Final mark"
        return titles.get(str(obj.assessment_id), "")


class MyGradeSerializer(StrictModelSerializer):
    """A student's own PUBLISHED grade (no grader/approver identities)."""

    offering_id = serializers.UUIDField(source="enrolment.offering_id", read_only=True)
    course_code = serializers.CharField(source="enrolment.offering.course.code", read_only=True)
    course_title = serializers.CharField(source="enrolment.offering.course.title", read_only=True)
    assessment_title = serializers.SerializerMethodField()
    published_at = serializers.DateTimeField(source="updated_at", read_only=True)

    class Meta:
        model = Grade
        fields = ["id", "offering_id", "course_code", "course_title", "assessment_type", "assessment_id",
                  "assessment_title", "score", "rubric_scores", "status", "version", "published_at"]
        read_only_fields = fields

    get_assessment_title = GradeSerializer.get_assessment_title


def _rubric_scores_field():
    return serializers.ListField(child=serializers.DecimalField(min_value=0, **SCORE), required=False,
                                 allow_empty=False, max_length=MAX_RUBRIC_CRITERIA)


def _score_or_rubric(attrs):
    if attrs.get("score") is None and not attrs.get("rubric_scores"):
        raise serializers.ValidationError({"score": ["Give a score or rubric_scores."]})
    return attrs


class GradeEnterSerializer(StrictSerializer):
    enrolment_id = serializers.UUIDField()
    assessment_type = serializers.ChoiceField(choices=AssessmentType.choices)
    assessment_id = serializers.UUIDField()
    score = serializers.DecimalField(min_value=0, required=False, **SCORE)
    rubric_scores = _rubric_scores_field()  # assignments with a rubric: the server derives score

    def validate(self, attrs):
        return _score_or_rubric(attrs)


class GradeEditSerializer(StrictSerializer):
    score = serializers.DecimalField(min_value=0, required=False, **SCORE)
    rubric_scores = _rubric_scores_field()
    reason = serializers.CharField(max_length=2000)

    def validate(self, attrs):
        return _score_or_rubric(attrs)


class ReasonSerializer(StrictSerializer):
    reason = serializers.CharField(max_length=2000)


class BulkIdsSerializer(StrictSerializer):
    ids = serializers.ListField(child=serializers.UUIDField(), min_length=1, max_length=200)


class GradeHistorySerializer(StrictModelSerializer):
    changed_by_name = serializers.CharField(source="changed_by.full_name", read_only=True)
    reason = serializers.CharField(read_only=True)  # encrypted field: explicit, else DRF's ModelField leaks ciphertext

    class Meta:
        model = GradeHistory
        fields = ["id", "old_score", "new_score", "changed_by", "changed_by_name", "reason", "changed_at"]
        read_only_fields = fields


# --------------------------------------------------------------------------- change requests
class GradeRequestCreateSerializer(StrictSerializer):
    grade_id = serializers.UUIDField()
    kind = serializers.ChoiceField(choices=GradeRequestKind.choices)
    reason = serializers.CharField(max_length=2000)
    proposed_score = serializers.DecimalField(min_value=0, required=False, allow_null=True, **SCORE)


class GradeRequestSerializer(StrictModelSerializer):
    grade_id = serializers.UUIDField(read_only=True)
    student_name = serializers.CharField(source="grade.enrolment.user.full_name", read_only=True)
    course_code = serializers.CharField(source="grade.enrolment.offering.course.code", read_only=True)
    assessment_type = serializers.CharField(source="grade.assessment_type", read_only=True)
    current_score = serializers.DecimalField(source="grade.score", read_only=True, **SCORE)
    requested_by_name = serializers.CharField(source="requested_by.full_name", read_only=True)
    reason = serializers.CharField(read_only=True)  # encrypted field: explicit, else DRF's ModelField leaks ciphertext
    decision_note = serializers.SerializerMethodField()

    def get_decision_note(self, obj) -> str:
        return obj.decision_note or ""

    class Meta:
        model = GradeChangeRequest
        fields = ["id", "grade_id", "kind", "student_name", "course_code", "assessment_type", "current_score",
                  "requested_by", "requested_by_name", "reason", "proposed_score", "status", "decided_by",
                  "decided_at", "decision_note", "created_at"]
        read_only_fields = fields


class DecisionSerializer(StrictSerializer):
    decision = serializers.ChoiceField(choices=[GradeRequestStatus.APPROVED, GradeRequestStatus.REJECTED])
    note = serializers.CharField(max_length=2000)
    final_score = serializers.DecimalField(min_value=0, required=False, allow_null=True, **SCORE)


# --------------------------------------------------------------------------- coursework files (WP2)
def _utc_iso(value) -> str:
    import datetime as _dt

    return value.astimezone(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class SubmissionFileReceiptSerializer(StrictModelSerializer):
    """The receipt a student keeps: metadata and the SHA-256, never the content or a storage path."""

    assignment_id = serializers.UUIDField(read_only=True)
    received_at = serializers.SerializerMethodField()
    receipt = serializers.SerializerMethodField()

    class Meta:
        model = SubmissionFile
        fields = ["id", "assignment_id", "original_filename", "extension", "size_bytes", "sha256", "received_at",
                  "is_late", "scan_status", "receipt"]
        read_only_fields = fields

    def get_received_at(self, obj) -> str:
        return _utc_iso(obj.received_at)

    def get_receipt(self, obj) -> str:
        stamp = _utc_iso(obj.received_at).removesuffix("Z")
        return f"SecureLearn receipt {obj.pk}: SHA-256 {obj.sha256} received {stamp} UTC"


class StaffSubmissionFileSerializer(SubmissionFileReceiptSerializer):
    student = serializers.SerializerMethodField()

    class Meta(SubmissionFileReceiptSerializer.Meta):
        fields = SubmissionFileReceiptSerializer.Meta.fields + ["student"]
        read_only_fields = fields

    def get_student(self, obj) -> dict:
        return {"id": str(obj.student_id), "full_name": obj.student.full_name}
