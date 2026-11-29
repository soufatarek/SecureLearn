"""Assessment: assignments, submissions, quizzes, questions, quiz_attempts, grades, grade_history,
plus extension table grade_change_requests (E1). FROZEN (see SPEC change control)."""

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.core.fields import EncryptedJSONField, SanitisedHTMLField
from apps.core.models import InsertOnlyModelMixin, UUIDModel, enum_check
from apps.core.sanitiser import PROFILE_RICH
from apps.core.scoping import via_offering

SCORE = {"max_digits": 5, "decimal_places": 2}  # NUMERIC(5,2)


class Assignment(UUIDModel):
    offering = models.ForeignKey("academics.CourseOffering", on_delete=models.PROTECT, related_name="assignments")
    title = models.TextField()
    instructions = models.TextField()  # plain text; rendered as text (never as HTML)
    due_at = models.DateTimeField()
    max_score = models.DecimalField(**SCORE)
    # Extension E5 (rubrics, SPEC D19): [{"criterion": str, "max_points": "10.00"}, ...] whose points sum
    # to max_score. Validated by AssessmentSerializer; frozen once any grade exists for the assignment.
    rubric = models.JSONField(null=True, blank=True)

    rbac = via_offering("offering")

    class Meta:
        db_table = "assignments"
        ordering = ["due_at"]
        constraints = [models.CheckConstraint(condition=models.Q(max_score__gt=0), name="assignments_max_score_gt_0")]


class Submission(UUIDModel):
    """Typed online answer (no uploads). submitted_at/is_late are set from server time only.
    Postgres RLS: owner and course staff (core migration 0001)."""

    assignment = models.ForeignKey(Assignment, on_delete=models.PROTECT, related_name="submissions")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="submissions")
    answer_html_sanitised = SanitisedHTMLField(profile=PROFILE_RICH)
    submitted_at = models.DateTimeField(default=timezone.now)
    is_late = models.BooleanField(default=False)
    similarity_score = models.DecimalField(**SCORE, null=True, blank=True)

    rbac = via_offering("assignment__offering", owner=("student_id",))

    class Meta:
        db_table = "submissions"
        constraints = [
            models.UniqueConstraint(fields=["assignment", "student"], name="submissions_one_per_student"),
            models.CheckConstraint(
                condition=models.Q(similarity_score__isnull=True)
                | (models.Q(similarity_score__gte=0) & models.Q(similarity_score__lte=100)),
                name="submissions_similarity_0_100",
            ),
        ]


class Quiz(UUIDModel):
    offering = models.ForeignKey("academics.CourseOffering", on_delete=models.PROTECT, related_name="quizzes")
    title = models.TextField()
    time_limit = models.PositiveIntegerField()  # minutes, enforced on the server

    rbac = via_offering("offering")

    class Meta:
        db_table = "quizzes"
        constraints = [models.CheckConstraint(condition=models.Q(time_limit__gt=0), name="quizzes_time_limit_gt_0")]


class QuestionType(models.TextChoices):
    MCQ = "MCQ"
    TRUE_FALSE = "TRUE_FALSE"
    SHORT = "SHORT"
    ESSAY = "ESSAY"


class Question(UUIDModel):
    """answer_key_enc is encrypted and NEVER serialised to the browser (any role).
    Formats: MCQ {"correct": [int, ...]}; TRUE_FALSE {"correct": bool};
    SHORT {"accepted": [str, ...], "case_sensitive": bool}; ESSAY {"guidance": str} or null.
    options (extension E3): MCQ choices shown to students, e.g. ["A", "B", "C"]."""

    quiz = models.ForeignKey(Quiz, on_delete=models.PROTECT, related_name="questions")
    type = models.CharField(max_length=16, choices=QuestionType.choices)
    body = models.TextField()  # plain-text prompt
    options = models.JSONField(null=True, blank=True)  # E3
    answer_key = EncryptedJSONField(db_column="answer_key_enc")

    rbac = via_offering("quiz__offering")

    class Meta:
        db_table = "questions"
        ordering = ["created_at"]
        constraints = [
            enum_check("type", QuestionType, "questions_type_valid"),
            models.CheckConstraint(condition=~models.Q(type=QuestionType.MCQ) | models.Q(options__isnull=False),
                                   name="questions_mcq_has_options"),
        ]


class QuizAttempt(UUIDModel):
    """One attempt per student per quiz. Deadline = started_at + quiz.time_limit (server clock).
    submitted_at (extension E4) marks the attempt final. Postgres RLS: owner and course staff."""

    quiz = models.ForeignKey(Quiz, on_delete=models.PROTECT, related_name="attempts")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="quiz_attempts")
    started_at = models.DateTimeField(default=timezone.now)
    answers_json = models.JSONField(default=dict)  # JSONB on Postgres: {question_id: answer}
    score = models.DecimalField(**SCORE, null=True, blank=True)
    submitted_at = models.DateTimeField(null=True, blank=True)  # E4

    rbac = via_offering("quiz__offering", owner=("student_id",))

    class Meta:
        db_table = "quiz_attempts"
        constraints = [
            models.UniqueConstraint(fields=["quiz", "student"], name="quiz_attempts_one_per_student"),
            models.CheckConstraint(condition=models.Q(score__isnull=True) | models.Q(score__gte=0),
                                   name="quiz_attempts_score_gte_0"),
        ]


class AssessmentType(models.TextChoices):
    ASSIGNMENT = "ASSIGNMENT"  # assessment_id -> assignments.id
    QUIZ = "QUIZ"  # assessment_id -> quizzes.id
    FINAL = "FINAL"  # overall course mark; assessment_id -> course_offerings.id


class GradeStatus(models.TextChoices):
    DRAFT = "DRAFT"
    SUBMITTED = "SUBMITTED"
    APPROVED = "APPROVED"
    PUBLISHED = "PUBLISHED"


class Grade(UUIDModel):
    """Workflow DRAFT -> SUBMITTED -> APPROVED -> PUBLISHED (SUBMITTED -> DRAFT on return).
    DB CHECK: approved_by <> graded_by (separation of duties). Students only ever see PUBLISHED."""

    enrolment = models.ForeignKey("academics.Enrolment", on_delete=models.PROTECT, related_name="grades")
    assessment_type = models.CharField(max_length=16, choices=AssessmentType.choices)
    assessment_id = models.UUIDField()
    score = models.DecimalField(**SCORE)
    status = models.CharField(max_length=16, choices=GradeStatus.choices, default=GradeStatus.DRAFT)
    graded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+",
                                  db_column="graded_by")
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                    related_name="+", db_column="approved_by")
    # Extension E5: per-criterion points aligned with assignments.rubric, e.g. ["8.00", "7.50"].
    # When present, score == sum(rubric_scores) (enforced by the grading service).
    rubric_scores = models.JSONField(null=True, blank=True)

    rbac = via_offering("enrolment__offering", owner=("enrolment__user_id",))

    class Meta:
        db_table = "grades"
        constraints = [
            enum_check("assessment_type", AssessmentType, "grades_assessment_type_valid"),
            enum_check("status", GradeStatus, "grades_status_valid"),
            models.CheckConstraint(condition=~models.Q(approved_by=models.F("graded_by")),
                                   name="grades_approver_not_grader"),
            models.CheckConstraint(
                condition=~models.Q(status__in=[GradeStatus.APPROVED, GradeStatus.PUBLISHED])
                | models.Q(approved_by__isnull=False),
                name="grades_approved_requires_approver",
            ),
            models.CheckConstraint(condition=models.Q(score__gte=0), name="grades_score_gte_0"),
            models.UniqueConstraint(fields=["enrolment", "assessment_type", "assessment_id"],
                                    name="grades_one_per_assessment"),
        ]


class GradeHistory(InsertOnlyModelMixin, UUIDModel):
    """Insert-only (ORM mixin + Postgres trigger). Every score change writes one row."""

    grade = models.ForeignKey(Grade, on_delete=models.PROTECT, related_name="history")
    old_score = models.DecimalField(**SCORE, null=True, blank=True)
    new_score = models.DecimalField(**SCORE)
    changed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+",
                                   db_column="changed_by")
    reason = models.TextField()
    changed_at = models.DateTimeField(default=timezone.now)

    rbac = via_offering("grade__enrolment__offering")

    class Meta:
        db_table = "grade_history"
        ordering = ["changed_at"]
        constraints = [models.CheckConstraint(condition=~models.Q(reason=""), name="grade_history_reason_required")]


class GradeRequestKind(models.TextChoices):
    APPEAL = "APPEAL"  # student appeals own PUBLISHED grade
    CORRECTION = "CORRECTION"  # instructor/registrar requests change to a PUBLISHED grade


class GradeRequestStatus(models.TextChoices):
    OPEN = "OPEN"
    APPROVED = "APPROVED"  # score changed + grade_history row + audit, atomically
    REJECTED = "REJECTED"


class GradeChangeRequest(UUIDModel):
    """Extension E1: appeals and the 'audited request' required to change a PUBLISHED grade."""

    grade = models.ForeignKey(Grade, on_delete=models.PROTECT, related_name="change_requests")
    kind = models.CharField(max_length=16, choices=GradeRequestKind.choices)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+",
                                     db_column="requested_by")
    reason = models.TextField()
    proposed_score = models.DecimalField(**SCORE, null=True, blank=True)
    status = models.CharField(max_length=16, choices=GradeRequestStatus.choices, default=GradeRequestStatus.OPEN)
    decided_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                   related_name="+", db_column="decided_by")
    decided_at = models.DateTimeField(null=True, blank=True)
    decision_note = models.TextField(blank=True, default="")

    rbac = via_offering("grade__enrolment__offering", owner=("requested_by_id",))

    class Meta:
        db_table = "grade_change_requests"
        constraints = [
            enum_check("kind", GradeRequestKind, "grade_requests_kind_valid"),
            enum_check("status", GradeRequestStatus, "grade_requests_status_valid"),
            models.CheckConstraint(condition=~models.Q(decided_by=models.F("requested_by")),
                                   name="grade_requests_decider_not_requester"),
            models.CheckConstraint(condition=~models.Q(reason=""), name="grade_requests_reason_required"),
            models.CheckConstraint(
                condition=(models.Q(status=GradeRequestStatus.OPEN, decided_by__isnull=True)
                           | (~models.Q(status=GradeRequestStatus.OPEN) & models.Q(decided_by__isnull=False))),
                name="grade_requests_decision_consistent",
            ),
        ]
