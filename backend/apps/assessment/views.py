"""Assessment API (WP5). Every view declares required_permissions (deny by default, R-PERM);
every queryset goes through scope_filter (R-SCOPE); owners come from request.user (R-OWNER);
time comes from the server clock (R-TIME)."""

from __future__ import annotations

import logging
import re

from django.db import transaction
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import generics, status
from rest_framework.exceptions import MethodNotAllowed, NotAuthenticated, NotFound, PermissionDenied, ValidationError
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import SAFE_METHODS
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.assessment.models import (
    Assignment,
    AssessmentType,
    Grade,
    GradeChangeRequest,
    GradeHistory,
    GradeRequestKind,
    GradeStatus,
    Question,
    Quiz,
    QuizAttempt,
    ScanStatus,
    Submission,
    SubmissionFile,
)
from apps.audit.services import DENIAL_AUDITED_ATTR, Outcome, record
from apps.core.authentication import CsrfFailed
from apps.core.exceptions import error_body
from apps.core.pagination import DefaultPagination
from apps.core.params import enum_param
from apps.rbac.permissions import ScopedQuerysetMixin, required_for
from apps.rbac.services import has_permission, require, scope_filter, target_for

from . import serializers as s
from .services import grading, quiz as quiz_svc, submissions, uploads
from .services.common import (
    deny_if_student_rule,
    forbid_student_of,
    get_scoped,
    get_scoped_offering,
    get_scoped_staff,
    offering_of,
)
from .services.errors import (
    Conflict,
    FileNotAvailable,
    PreconditionFailed,
    PreconditionRequired,
    PublishedImmutable,
)
from .upload_handlers import LimitedTemporaryFileUploadHandler
from .tasks import compute_similarity

logger = logging.getLogger("securelearn.security")
_STRONG_ETAG = re.compile(r'"([0-9]{1,9})"')  # strong tags only (D35); W/"1" never matches


def scoped(view, queryset):
    """Scope a queryset by the permissions the current request needs."""
    return scope_filter(view.request.user, queryset, required_for(view.request, view))


class StudentOfGuardMixin:
    """Detail views: a caller who is an ACTIVE student of the object's offering gets 404 on staff reads
    and 403 sod_violation on every write, whatever their staff grant's scope (D25). rbac.scope_filter
    already drops those rows; this turns the write-side 404 into the audited 403."""

    guard_reads = False

    def get_object(self):
        read = self.request.method in SAFE_METHODS
        try:
            obj = super().get_object()
        except Http404:
            if not read:
                lookup_kwarg = self.lookup_url_kwarg or self.lookup_field
                rows = self.queryset.model._default_manager.filter(**{self.lookup_field: self.kwargs[lookup_kwarg]})
                deny_if_student_rule(self.request.user, rows, required_for(self.request, self), request=self.request)
            raise
        if not read or self.guard_reads:
            forbid_student_of(self.request.user, offering_of(obj), read=read, request=self.request)
        return obj


# =========================================================================== assignments
class OfferingNestedMixin:
    """List endpoints nested under /offerings/{id}/: an out-of-scope offering is a 404; a write refused
    only because the caller studies in the offering is a 403 sod_violation audited as ``sod_action`` (D25)."""

    sod_action: str | None = None

    def get_offering(self):
        write = self.request.method not in SAFE_METHODS
        return get_scoped_offering(self.request.user, self.kwargs["offering_id"], required_for(self.request, self),
                                   write=write, action=self.sod_action if write else None, request=self.request)


class AssignmentListCreate(OfferingNestedMixin, ScopedQuerysetMixin, generics.ListCreateAPIView):
    serializer_class = s.AssignmentSerializer
    queryset = Assignment.objects.order_by("due_at", "id")
    required_permissions = {
        "GET": ("assignment.view", "assignment.view_enrolled"),
        "POST": "assignment.manage",
    }
    sod_action = "assignment.create"

    def get_queryset(self):
        self.get_offering()
        return super().get_queryset().filter(offering_id=self.kwargs["offering_id"])

    def perform_create(self, serializer):
        offering = self.get_offering()
        forbid_student_of(self.request.user, offering, read=False, action="assignment.create", request=self.request)
        require(self.request.user, "assignment.manage", target_for(offering))
        obj = serializer.save(offering=offering)
        record("assignment.create", request=self.request, object_type="assignment", object_id=obj.pk)


class AssignmentDetail(StudentOfGuardMixin, ScopedQuerysetMixin, generics.RetrieveUpdateDestroyAPIView):
    serializer_class = s.AssignmentSerializer
    queryset = Assignment.objects.all()
    http_method_names = ["get", "patch", "delete", "head", "options"]
    required_permissions = {
        "GET": ("assignment.view", "assignment.view_enrolled"),
        "PATCH": "assignment.manage",
        "DELETE": "assignment.manage",
    }

    def perform_update(self, serializer):
        inst, data = serializer.instance, serializer.validated_data
        changes_marking = ("rubric" in data and data["rubric"] != inst.rubric) or (
            "max_score" in data and data["max_score"] != inst.max_score)
        if changes_marking and Grade.objects.filter(assessment_type=AssessmentType.ASSIGNMENT,
                                                    assessment_id=inst.pk).exists():
            raise Conflict("The maximum score and rubric cannot change once grades exist for this assignment.")
        obj = serializer.save()
        record("assignment.update", request=self.request, object_type="assignment", object_id=obj.pk)

    def perform_destroy(self, instance):
        if instance.submissions.exists():
            raise Conflict("An assignment with submissions cannot be deleted.")
        pk = instance.pk
        instance.delete()
        record("assignment.delete", request=self.request, object_type="assignment", object_id=pk)


class OwnSubmissionView(APIView):
    """GET own submission (404 if none) / PUT create or replace it."""

    required_permissions = {"GET": "submission.view_own", "PUT": "submission.create_own"}

    def get(self, request, assignment_id):
        qs = scope_filter(request.user, Submission.objects.all(), "submission.view_own")
        sub = get_object_or_404(qs, assignment_id=assignment_id)
        return Response(s.OwnSubmissionSerializer(sub).data)

    def put(self, request, assignment_id):
        # "_own" codes cannot scope Assignment rows, so reachability uses the enrolled-student view code.
        assignment = get_scoped(request.user, Assignment, "assignment.view_enrolled", pk=assignment_id)
        data = s.SubmissionInputSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        sub, created = submissions.submit_answer(
            user=request.user, assignment=assignment, answer_html=data.validated_data["answer_html"], request=request)
        return Response(s.OwnSubmissionSerializer(sub).data,
                        status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


class ReadOrPostOnlyMixin:
    """Coursework files are never replaced, edited or deleted by the app: every other method is a 405
    (answered before authentication and permission checks, so it reveals nothing)."""

    def initial(self, request, *args, **kwargs):
        if request.method not in self.read_methods + self.write_methods:
            raise MethodNotAllowed(request.method)
        super().initial(request, *args, **kwargs)

    read_methods: tuple[str, ...] = ("GET", "HEAD", "OPTIONS")
    write_methods: tuple[str, ...] = ()


class AssignmentFilesView(ReadOrPostOnlyMixin, APIView):
    """POST: a student uploads one coursework file (D34). GET: staff list the files of an assignment."""

    required_permissions = {"GET": "submission.view", "POST": "submission.create_own"}
    parser_classes = [MultiPartParser]
    paginated = True
    write_methods = ("POST",)

    @property
    def throttle_scope(self):  # uploads are throttled ("upload"); reading is not
        request = getattr(self, "request", None)
        return "upload" if request is not None and request.method == "POST" else None

    def initial(self, request, *args, **kwargs):
        if request.method == "POST":
            # Refuse before a single body byte is parsed or spooled to disk: the real checks run later (they need
            # the body for the CSRF form field), so an unauthenticated caller must not get that far.
            if not request.META.get("HTTP_AUTHORIZATION", "").startswith("Bearer "):
                raise NotAuthenticated()
            if not request.META.get("HTTP_X_CSRFTOKEN") and not getattr(request._request, "_dont_enforce_csrf_checks", False):
                # Not yet authenticated, so there is no actor to audit; tell the handler not to authenticate (and parse
                # the body) just to write a denial row.
                setattr(request, DENIAL_AUDITED_ATTR, True)
                raise CsrfFailed()
            # DRF's CSRF check parses the body, so the streaming, size-capped handler must be installed first.
            request._request.upload_handlers = [LimitedTemporaryFileUploadHandler(request._request)]
        super().initial(request, *args, **kwargs)

    def post(self, request, assignment_id):
        # "_own" codes cannot scope Assignment rows, so reachability uses the enrolled-student view code.
        assignment = get_scoped(request.user, Assignment, "assignment.view_enrolled", pk=assignment_id)
        fields = request.data  # parses the body now (the size-capped handler sets the flag below while parsing)
        if getattr(request._request, "upload_too_large", False):
            raise ValidationError({"file": [uploads.R_SIZE]})
        unknown = (set(fields.keys()) | set(request.FILES.keys())) - {"file"}
        if unknown:
            raise ValidationError({key: ["Unknown field."] for key in sorted(unknown)})
        files = request.FILES.getlist("file")
        if len(files) != 1:
            raise ValidationError({"file": ["Exactly one file is required."]})
        row = uploads.submit_file(user=request.user, assignment=assignment, uploaded_file=files[0], request=request)
        return Response(s.SubmissionFileReceiptSerializer(row).data, status=status.HTTP_201_CREATED)

    def get(self, request, assignment_id):
        get_scoped_staff(request.user, Assignment, "submission.view", pk=assignment_id)
        qs = scope_filter(request.user, SubmissionFile.objects.filter(assignment_id=assignment_id)
                          .select_related("student"), "submission.view").order_by("-received_at", "id")
        paginator = DefaultPagination()
        page = paginator.paginate_queryset(qs, request)
        return paginator.get_paginated_response(s.StaffSubmissionFileSerializer(page, many=True).data)


class OwnAssignmentFilesView(ReadOrPostOnlyMixin, APIView):
    """GET: the student's own files for an assignment, newest first."""

    required_permissions = {"GET": "submission.view_own"}

    def get(self, request, assignment_id):
        get_scoped(request.user, Assignment, "assignment.view_enrolled", pk=assignment_id)
        qs = scope_filter(request.user, SubmissionFile.objects.filter(assignment_id=assignment_id),
                          "submission.view_own").order_by("-received_at", "id")
        return Response(s.SubmissionFileReceiptSerializer(qs, many=True).data)


def _scoped_file(request, pk) -> SubmissionFile:
    """One file the caller may see: their own, else (staff) through the submission.view scope with D25."""
    own = scope_filter(request.user, SubmissionFile.objects.filter(pk=pk, student=request.user),
                       "submission.view_own").first()
    if own is not None:
        return own
    return get_scoped_staff(request.user, SubmissionFile, "submission.view", pk=pk)


class SubmissionFileDetail(ReadOrPostOnlyMixin, APIView):
    required_permissions = {"GET": ("submission.view", "submission.view_own")}

    def get(self, request, pk):
        row = _scoped_file(request, pk)
        serializer = s.SubmissionFileReceiptSerializer if row.student_id == request.user.pk \
            else s.StaffSubmissionFileSerializer
        return Response(serializer(row).data)


class SubmissionFileDownload(ReadOrPostOnlyMixin, APIView):
    """Only a CLEAN file is ever served (fail closed), as an attachment, never inline. GET only (no HEAD)."""

    read_methods = ("GET", "OPTIONS")

    required_permissions = {"GET": ("submission.view", "submission.view_own")}

    def get(self, request, pk):
        row = _scoped_file(request, pk)
        if row.scan_status != ScanStatus.CLEAN:
            record("submission_file.download", request=request, object_type="submission_file", object_id=row.pk,
                   outcome=Outcome.DENIED)
            raise FileNotAvailable()
        try:
            handle = open(uploads.path_for(row), "rb")  # clean/ only: the worker moves a file there after a CLEAN scan
        except OSError:
            # The row says CLEAN but the scan worker never promoted the file: the status was changed outside the
            # scanner (for example by SQL) or the file was removed. Never served; audited and alerted as tampering.
            record("submission_file.download", request=request, object_type="submission_file", object_id=row.pk,
                   outcome=Outcome.DENIED)
            logger.error("clean row without a promoted file",
                         extra={"event": "upload.clean_without_file", "file_id": str(row.pk)})
            raise FileNotAvailable() from None
        record("submission_file.download", request=request, object_type="submission_file", object_id=row.pk)
        response = FileResponse(handle, as_attachment=True, filename=f"submission-{row.pk}.{row.extension}",
                                content_type=row.content_type)
        response["X-Content-Type-Options"] = "nosniff"
        response["Content-Security-Policy"] = "default-src 'none'; sandbox"
        response["Cross-Origin-Resource-Policy"] = "same-origin"
        return response


class SubmissionList(ScopedQuerysetMixin, generics.ListAPIView):
    serializer_class = s.SubmissionSerializer
    queryset = Submission.objects.select_related("student").order_by("submitted_at", "id")
    required_permissions = {"GET": "submission.view"}

    def get_queryset(self):
        get_scoped_staff(self.request.user, Assignment, "submission.view", pk=self.kwargs["assignment_id"])
        return super().get_queryset().filter(assignment_id=self.kwargs["assignment_id"])


class SimilarityView(APIView):
    required_permissions = {"POST": "assignment.manage"}

    def post(self, request, assignment_id):
        assignment = get_scoped_staff(request.user, Assignment, "assignment.manage", write=True,
                                      action="assignment.similarity", request=request, pk=assignment_id)
        compute_similarity.delay(str(assignment.pk), str(request.user.pk))
        record("assignment.similarity", request=request, object_type="assignment", object_id=assignment.pk)
        return Response({}, status=status.HTTP_202_ACCEPTED)


# =========================================================================== quizzes
class QuizListCreate(OfferingNestedMixin, ScopedQuerysetMixin, generics.ListCreateAPIView):
    serializer_class = s.QuizSerializer
    queryset = Quiz.objects.order_by("created_at", "id")
    required_permissions = {"GET": ("quiz.view", "quiz.view_enrolled"), "POST": "quiz.manage"}
    sod_action = "quiz.create"

    def get_queryset(self):
        self.get_offering()
        return super().get_queryset().filter(offering_id=self.kwargs["offering_id"])

    def perform_create(self, serializer):
        offering = self.get_offering()
        forbid_student_of(self.request.user, offering, read=False, action="quiz.create", request=self.request)
        require(self.request.user, "quiz.manage", target_for(offering))
        obj = serializer.save(offering=offering)
        record("quiz.create", request=self.request, object_type="quiz", object_id=obj.pk)


class QuizDetail(StudentOfGuardMixin, ScopedQuerysetMixin, generics.RetrieveUpdateAPIView):
    serializer_class = s.QuizSerializer
    queryset = Quiz.objects.all()
    http_method_names = ["get", "patch", "head", "options"]
    required_permissions = {"GET": ("quiz.view", "quiz.view_enrolled"), "PATCH": "quiz.manage"}

    def perform_update(self, serializer):
        quiz = self.get_object()
        if ("time_limit" in serializer.validated_data and serializer.validated_data["time_limit"] != quiz.time_limit
                and quiz.attempts.exists()):
            raise Conflict("The time limit cannot change once attempts exist.")
        obj = serializer.save()
        record("quiz.update", request=self.request, object_type="quiz", object_id=obj.pk)


def _ensure_no_attempts(quiz: Quiz) -> None:
    if quiz.attempts.exists():
        raise Conflict("Questions cannot be changed once any attempt exists.")


class QuestionListCreate(ScopedQuerysetMixin, generics.ListCreateAPIView):
    """Staff only. Students never call this; the key is write-only (D12)."""

    serializer_class = s.QuestionSerializer
    queryset = Question.objects.order_by("created_at", "id")
    required_permissions = {"GET": "quiz.view", "POST": "quiz.manage"}

    def get_queryset(self):
        get_scoped_staff(self.request.user, Quiz, "quiz.view", pk=self.kwargs["quiz_id"])
        return super().get_queryset().filter(quiz_id=self.kwargs["quiz_id"])

    def perform_create(self, serializer):
        quiz = get_scoped_staff(self.request.user, Quiz, "quiz.manage", write=True, action="question.create",
                                request=self.request, pk=self.kwargs["quiz_id"])
        _ensure_no_attempts(quiz)
        obj = serializer.save(quiz=quiz)
        record("question.create", request=self.request, object_type="question", object_id=obj.pk)


class QuestionDetail(StudentOfGuardMixin, ScopedQuerysetMixin, generics.RetrieveUpdateDestroyAPIView):
    guard_reads = True  # staff-only endpoint: the answer key must not reach an enrolled student
    serializer_class = s.QuestionSerializer
    queryset = Question.objects.select_related("quiz")
    http_method_names = ["get", "patch", "delete", "head", "options"]
    required_permissions = {"GET": "quiz.view", "PATCH": "quiz.manage", "DELETE": "quiz.manage"}

    def perform_update(self, serializer):
        _ensure_no_attempts(serializer.instance.quiz)
        obj = serializer.save()
        record("question.update", request=self.request, object_type="question", object_id=obj.pk)

    def perform_destroy(self, instance):
        _ensure_no_attempts(instance.quiz)
        pk = instance.pk
        instance.delete()
        record("question.delete", request=self.request, object_type="question", object_id=pk)


# =========================================================================== quiz attempts
def _attempt_payload(attempt: QuizAttempt, quiz: Quiz, questions, now) -> dict:
    return {
        **s.OwnAttemptSerializer(attempt).data,
        "time_limit": quiz.time_limit,
        "deadline": quiz_svc.deadline_for(attempt, quiz),
        "server_time": now,  # the UI counts down against this, never against the device clock
        "questions": s.StudentQuestionSerializer(questions, many=True).data,
    }


def _expired_response(request, message: str) -> Response:
    rid = getattr(request, "request_id", None)
    return Response(error_body("quiz_time_expired", message, rid), status=status.HTTP_409_CONFLICT)


class QuizAttemptView(APIView):
    """POST start / GET own attempt / PATCH save answers. One attempt per student per quiz."""

    required_permissions = {"GET": "quiz_attempt.view_own", "POST": "quiz.attempt_own", "PATCH": "quiz.attempt_own"}

    def _quiz(self, request, quiz_id) -> Quiz:
        # "_own" codes cannot scope Quiz rows, so reachability uses the enrolled-student view code.
        return get_scoped(request.user, Quiz, "quiz.view_enrolled", pk=quiz_id)

    def _own_attempt(self, request, quiz_id) -> QuizAttempt:
        qs = scope_filter(request.user, QuizAttempt.objects.select_for_update().select_related("quiz__offering"),
                          "quiz_attempt.view_own")
        return get_object_or_404(qs, quiz_id=quiz_id)

    def post(self, request, quiz_id):
        quiz = self._quiz(request, quiz_id)
        attempt = quiz_svc.start_attempt(user=request.user, quiz=quiz, request=request)
        questions = list(quiz.questions.all())
        return Response(_attempt_payload(attempt, quiz, questions, timezone.now()), status=status.HTTP_201_CREATED)

    @transaction.atomic
    def get(self, request, quiz_id):
        attempt = self._own_attempt(request, quiz_id)
        quiz = attempt.quiz
        questions = list(quiz.questions.all())
        now = timezone.now()
        quiz_svc.expire_if_needed(attempt, quiz, questions, now)
        return Response(_attempt_payload(attempt, quiz, questions, now))

    @transaction.atomic
    def patch(self, request, quiz_id):
        attempt = self._own_attempt(request, quiz_id)
        quiz = attempt.quiz
        questions = list(quiz.questions.all())
        now = timezone.now()
        data = s.AnswersInputSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        if attempt.submitted_at is not None:
            raise Conflict("This attempt has already been submitted.")
        if now > quiz_svc.deadline_for(attempt, quiz):
            quiz_svc.expire_if_needed(attempt, quiz, questions, now)
            return _expired_response(request, "The time limit has passed; answers can no longer be saved.")
        quiz_svc.save_answers(attempt, questions, data.validated_data["answers"])
        return Response(_attempt_payload(attempt, quiz, questions, now))


class QuizAttemptSubmitView(QuizAttemptView):
    required_permissions = {"POST": "quiz.attempt_own"}

    @transaction.atomic
    def post(self, request, quiz_id):
        attempt = self._own_attempt(request, quiz_id)
        quiz = attempt.quiz
        questions = list(quiz.questions.all())
        now = timezone.now()
        data = s.SubmitAttemptInputSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        if attempt.submitted_at is not None:
            raise Conflict("This attempt has already been submitted.")
        deadline = quiz_svc.deadline_for(attempt, quiz)
        if now > deadline + quiz_svc.grace():
            # Too late: late answers are discarded; what was saved before the deadline is marked.
            quiz_svc.expire_if_needed(attempt, quiz, questions, now)
            return _expired_response(request, "The time limit has passed; your saved answers were submitted.")
        # The grace window only absorbs network delay for the submit itself: answers carried in the
        # body are accepted only up to the deadline, never during the grace period (R-TIME).
        if "answers" in data.validated_data and now <= deadline:
            quiz_svc.save_answers(attempt, questions, data.validated_data["answers"])
        quiz_svc.finalise(attempt, questions, now)
        record("quiz.attempt.submit", request=request, object_type="quiz_attempt", object_id=attempt.pk)
        return Response(_attempt_payload(attempt, quiz, questions, now))


class QuizAttemptList(ScopedQuerysetMixin, generics.ListAPIView):
    serializer_class = s.StaffAttemptSerializer
    queryset = QuizAttempt.objects.select_related("student").order_by("started_at", "id")
    required_permissions = {"GET": "quiz_attempt.view"}

    def get_queryset(self):
        get_scoped_staff(self.request.user, Quiz, "quiz_attempt.view", pk=self.kwargs["quiz_id"])
        return super().get_queryset().filter(quiz_id=self.kwargs["quiz_id"])


class QuizAttemptMarkView(APIView):
    required_permissions = {"POST": "quiz_attempt.grade"}

    @transaction.atomic
    def post(self, request, pk):
        qs = scope_filter(request.user, QuizAttempt.objects.select_for_update().select_related("student"),
                          "quiz_attempt.grade")
        attempt = qs.filter(pk=pk).first()
        if attempt is None:
            deny_if_student_rule(request.user, QuizAttempt.objects.filter(pk=pk), "quiz_attempt.grade",
                                 action="quiz.attempt.mark", request=request, object_type="quiz_attempt", object_id=pk)
            raise NotFound()
        forbid_student_of(request.user, attempt.quiz.offering, read=False, action="quiz.attempt.mark", request=request)
        questions = list(attempt.quiz.questions.all())
        attempt = quiz_svc.apply_marks(attempt=attempt, questions=questions, raw=request.data, request=request)
        return Response(s.StaffAttemptSerializer(attempt).data)


# =========================================================================== grades
def _titles_for(grades) -> dict:
    a_ids = [g.assessment_id for g in grades if g.assessment_type == AssessmentType.ASSIGNMENT]
    q_ids = [g.assessment_id for g in grades if g.assessment_type == AssessmentType.QUIZ]
    titles = {str(pk): t for pk, t in Assignment.objects.filter(pk__in=a_ids).values_list("pk", "title")}
    titles.update({str(pk): t for pk, t in Quiz.objects.filter(pk__in=q_ids).values_list("pk", "title")})
    return titles


class TitlesMixin:
    """Resolves assessment titles for one page of grades with two queries."""

    _titles: dict = {}

    def paginate_queryset(self, queryset):
        page = super().paginate_queryset(queryset)
        self._titles = _titles_for(page or [])
        return page

    def get_serializer_context(self):
        return {**super().get_serializer_context(), "titles": self._titles}


GRADE_SELECT = ("enrolment__user", "enrolment__offering__course")


class GradebookView(OfferingNestedMixin, TitlesMixin, ScopedQuerysetMixin, generics.ListCreateAPIView):
    """GET scoped gradebook / POST enter a DRAFT grade."""
    allowed_query_params = ("status",)

    serializer_class = s.GradeSerializer
    queryset = Grade.objects.select_related(*GRADE_SELECT).order_by("enrolment__user__full_name", "assessment_type", "id")
    required_permissions = {"GET": "grade.view", "POST": "grade.enter"}
    sod_action = "grade.enter"

    def get_queryset(self):
        self.get_offering()
        qs = super().get_queryset().filter(enrolment__offering_id=self.kwargs["offering_id"])
        wanted = enum_param(self.request, "status", GradeStatus.values)
        if wanted:
            qs = qs.filter(status=wanted)
        return qs

    def create(self, request, *args, **kwargs):
        offering = self.get_offering()
        require(request.user, "grade.enter", target_for(offering))
        data = s.GradeEnterSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        grade = grading.enter_grade(user=request.user, offering=offering, request=request, **data.validated_data)
        grade = Grade.objects.select_related(*GRADE_SELECT).get(pk=grade.pk)
        return Response(s.GradeSerializer(grade, context={"titles": _titles_for([grade])}).data,
                        status=status.HTTP_201_CREATED)


class GradeQueueView(TitlesMixin, ScopedQuerysetMixin, generics.ListAPIView):
    """Grades in scope across offerings (HoD approval queue: ?status=SUBMITTED)."""
    allowed_query_params = ("status",)

    serializer_class = s.GradeSerializer
    queryset = Grade.objects.select_related(*GRADE_SELECT).order_by("updated_at", "id")
    required_permissions = {"GET": "grade.view"}

    def get_queryset(self):
        qs = super().get_queryset()  # scope_filter already drops offerings the caller studies in (D25)
        wanted = enum_param(self.request, "status", GradeStatus.values)
        if wanted:
            qs = qs.filter(status=wanted)
        return qs


class MyGradesView(TitlesMixin, ScopedQuerysetMixin, generics.ListAPIView):
    """A student's own grades: PUBLISHED only, enforced here and never configurable by the client."""

    serializer_class = s.MyGradeSerializer
    queryset = Grade.objects.select_related("enrolment__offering__course").order_by("-updated_at", "id")
    required_permissions = {"GET": "grade.view_own"}

    def get_queryset(self):
        return super().get_queryset().filter(status=GradeStatus.PUBLISHED)


def _grade_response(grade: Grade, http_status: int = 200) -> Response:
    """Grade JSON with ``ETag: "<version>"`` (D35)."""
    grade = Grade.objects.select_related(*GRADE_SELECT).get(pk=grade.pk)
    response = Response(s.GradeSerializer(grade, context={"titles": _titles_for([grade])}).data, status=http_status)
    response["ETag"] = f'"{grade.version}"'
    return response


def _expected_version(request) -> frozenset[int]:
    """Versions named by ``If-Match`` (D35). Missing or ``*`` gives 428; weak or malformed tags never match
    (412 when none is a usable strong tag). The grade matches when ANY listed strong tag is its version."""
    header = request.headers.get("If-Match", "").strip()
    if not header or header == "*":
        raise PreconditionRequired()
    versions = {int(m.group(1)) for part in header.split(",")[:8] if (m := _STRONG_ETAG.fullmatch(part.strip()))}
    if not versions:
        raise PreconditionFailed()
    return frozenset(versions)


class GradeDetail(generics.GenericAPIView):
    """GET a grade (with its ETag) / PATCH a DRAFT grade's score (reason and If-Match required).
    HoD holds no grade.enter, so cannot reach PATCH."""

    serializer_class = s.GradeEditSerializer
    required_permissions = {"GET": "grade.view", "PATCH": "grade.enter"}
    http_method_names = ["get", "patch", "options"]

    def get(self, request, pk):
        grade = get_scoped_staff(request.user, Grade, "grade.view", pk=pk)
        return _grade_response(grade)

    def patch(self, request, pk):
        grade = get_scoped_staff(request.user, Grade, "grade.enter", write=True, action="grade.edit",
                                 request=request, pk=pk)
        if grade.status == GradeStatus.PUBLISHED:
            record("grade.edit", request=request, object_type="grade", object_id=grade.pk,
                   outcome=Outcome.DENIED)
            raise PublishedImmutable()
        expected = _expected_version(request)
        data = s.GradeEditSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        updated = grading.edit_draft(user=request.user, grade_id=grade.pk, request=request,
                                     expected_version=expected, **data.validated_data)
        return _grade_response(updated)


TRANSITION_PERMISSION = {"submit": "grade.enter", "approve": "grade.approve", "publish": "grade.publish"}


class GradeTransitionView(APIView):
    action_name = ""  # submit | approve | publish

    def get_permissions(self):
        self.required_permissions = {"POST": TRANSITION_PERMISSION[self.action_name]}
        return super().get_permissions()

    def post(self, request, pk):
        perm = TRANSITION_PERMISSION[self.action_name]
        grade = get_scoped_staff(request.user, Grade, perm, write=True, action=f"grade.{self.action_name}",
                                 request=request, pk=pk)
        updated = grading.TRANSITIONS[self.action_name](user=request.user, grade_id=grade.pk, request=request)
        updated = Grade.objects.select_related(*GRADE_SELECT).get(pk=updated.pk)
        return Response(s.GradeSerializer(updated, context={"titles": _titles_for([updated])}).data)


class GradeSubmitView(GradeTransitionView):
    action_name = "submit"


class GradeApproveView(GradeTransitionView):
    action_name = "approve"


class GradePublishView(GradeTransitionView):
    action_name = "publish"


class GradeReturnView(APIView):
    required_permissions = {"POST": "grade.approve"}

    def post(self, request, pk):
        grade = get_scoped_staff(request.user, Grade, "grade.approve", write=True, action="grade.return",
                                 request=request, pk=pk)
        data = s.ReasonSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        updated = grading.return_grade(user=request.user, grade_id=grade.pk,
                                       reason=data.validated_data["reason"], request=request)
        updated = Grade.objects.select_related(*GRADE_SELECT).get(pk=updated.pk)
        return Response(s.GradeSerializer(updated, context={"titles": _titles_for([updated])}).data)


class GradeBulkView(APIView):
    """All-or-nothing bulk submit/approve/publish; every id must be in scope of the offering."""

    def get_permissions(self):
        self.required_permissions = {"POST": TRANSITION_PERMISSION.get(self.kwargs.get("action"))}
        return super().get_permissions()

    @transaction.atomic
    def post(self, request, offering_id, action):
        if action not in grading.TRANSITIONS:
            raise Http404
        perm = TRANSITION_PERMISSION[action]
        offering = get_scoped_offering(request.user, offering_id, perm, write=True, action=f"grade.bulk_{action}",
                                       request=request)
        forbid_student_of(request.user, offering, read=False, action=f"grade.bulk_{action}", request=request)
        data = s.BulkIdsSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        ids = list(dict.fromkeys(data.validated_data["ids"]))
        found = set(scope_filter(request.user, Grade.objects.all(), perm)
                    .filter(enrolment__offering_id=offering_id, pk__in=ids).values_list("pk", flat=True))
        if found != set(ids):
            raise NotFound()
        for grade_id in ids:
            grading.TRANSITIONS[action](user=request.user, grade_id=grade_id, request=request)
        record(f"grade.bulk_{action}", request=request, object_type="offering", object_id=offering_id)
        return Response({"updated": len(ids)})


class GradeHistoryView(generics.ListAPIView):
    serializer_class = s.GradeHistorySerializer
    required_permissions = {"GET": "grade_history.view"}

    def get_queryset(self):
        grade = get_scoped_staff(self.request.user, Grade, "grade_history.view", pk=self.kwargs["pk"])
        return GradeHistory.objects.filter(grade=grade).select_related("changed_by").order_by("changed_at", "id")


# =========================================================================== appeals / corrections
class GradeRequestListCreate(ScopedQuerysetMixin, generics.ListCreateAPIView):
    allowed_query_params = ("status",)
    serializer_class = s.GradeRequestSerializer
    queryset = (GradeChangeRequest.objects
                .select_related("grade__enrolment__user", "grade__enrolment__offering__course", "requested_by")
                .order_by("-created_at", "id"))
    required_permissions = {
        "GET": ("grade_request.view", "grade_request.view_own"),
        "POST": ("grade_request.create_own", "grade_request.create"),
    }

    def get_queryset(self):
        qs = super().get_queryset()
        wanted = enum_param(self.request, "status", ("OPEN", "APPROVED", "REJECTED"))
        if wanted:
            qs = qs.filter(status=wanted)
        return qs

    def create(self, request, *args, **kwargs):
        data = s.GradeRequestCreateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        kind = data.validated_data["kind"]
        perm = "grade_request.create_own" if kind == GradeRequestKind.APPEAL else "grade_request.create"
        if not has_permission(request.user, perm):
            raise PermissionDenied()
        grade_id = data.validated_data["grade_id"]
        grade = scope_filter(request.user, Grade.objects.select_related("enrolment__offering"), perm).filter(
            pk=grade_id).first()
        if grade is None:
            if kind == GradeRequestKind.CORRECTION:  # D25: no corrections on grades of an offering you study in
                deny_if_student_rule(request.user, Grade.objects.filter(pk=grade_id), perm,
                                     action="grade_request.correction", request=request, object_type="grade",
                                     object_id=grade_id)
            raise NotFound()
        if kind == GradeRequestKind.CORRECTION:
            forbid_student_of(request.user, grade.enrolment.offering, read=False, action="grade_request.correction",
                              request=request)
        obj = grading.create_change_request(
            user=request.user, grade=grade, kind=kind, reason=data.validated_data["reason"],
            proposed_score=data.validated_data.get("proposed_score"), request=request)
        obj = self.queryset.get(pk=obj.pk)
        return Response(s.GradeRequestSerializer(obj).data, status=status.HTTP_201_CREATED)


class GradeRequestDecideView(APIView):
    required_permissions = {"POST": "grade_request.decide"}

    def post(self, request, pk):
        obj = get_scoped_staff(request.user, GradeChangeRequest, "grade_request.decide", write=True,
                               action="grade_request.decide", request=request, pk=pk)
        data = s.DecisionSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        decided = grading.decide_change_request(user=request.user, request_id=obj.pk, request=request,
                                                **data.validated_data)
        decided = (GradeChangeRequest.objects
                   .select_related("grade__enrolment__user", "grade__enrolment__offering__course", "requested_by")
                   .get(pk=decided.pk))
        return Response(s.GradeRequestSerializer(decided).data)

