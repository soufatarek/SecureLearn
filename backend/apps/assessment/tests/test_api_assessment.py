"""Assessment API tests (WP5): permissions, scoping/IDOR, server-side time rules, answer-key secrecy,
separation of duties and the published-grade lock."""

import datetime
import inspect
import json
from decimal import Decimal

import pytest
from rest_framework import serializers as drf_serializers

from apps.academics.models import Enrolment
from apps.assessment import serializers as assessment_serializers
from apps.assessment.models import (
    Assignment,
    Grade,
    GradeChangeRequest,
    GradeHistory,
    Question,
    Quiz,
    QuizAttempt,
    Submission,
)
from apps.audit.models import AuditLog
from apps.rbac.models import ScopeType
from apps.rbac.services import grant_role
from django.utils import timezone

pytestmark = pytest.mark.django_db
BASE = "/api/v1/assessment/"
SECRET = "Zanzibar-Secret-Answer"


def url(path: str) -> str:
    return BASE + path


def enrolment(user, offering) -> Enrolment:
    return Enrolment.objects.get(user=user, offering=offering)


def audited(action: str) -> bool:
    return AuditLog.objects.filter(action=action).exists()


@pytest.fixture
def assignment_cs(world):
    return Assignment.objects.create(offering=world.offering_cs, title="Essay 1", instructions="Write.",
                                     due_at=timezone.now() + datetime.timedelta(days=3), max_score=Decimal("50"))


@pytest.fixture
def assignment_math(world):
    return Assignment.objects.create(offering=world.offering_math, title="Sheet 1", instructions="Solve.",
                                     due_at=timezone.now() + datetime.timedelta(days=3), max_score=Decimal("20"))


@pytest.fixture
def quiz_cs(world):
    quiz = Quiz.objects.create(offering=world.offering_cs, title="Quiz 1", time_limit=10)
    Question.objects.create(quiz=quiz, type="MCQ", body="Pick B", options=["A", "B", "C"],
                            answer_key={"correct": [1]})
    Question.objects.create(quiz=quiz, type="TRUE_FALSE", body="Sky is blue", answer_key={"correct": True})
    Question.objects.create(quiz=quiz, type="SHORT", body="Capital?", answer_key={"accepted": [SECRET]})
    return quiz


def qid(quiz, qtype):
    return str(quiz.questions.get(type=qtype).pk)


# =========================================================================== authn / authz basics
@pytest.mark.parametrize("path", ["my/grades/", "grades/", "grade-requests/"])
def test_anonymous_gets_401(api_client, path):
    assert api_client.get(url(path)).status_code == 401


def test_student_cannot_create_assignment(world, client_for):
    r = client_for(world.student).post(url(f"offerings/{world.offering_cs.pk}/assignments/"), {
        "title": "x", "instructions": "y", "due_at": "2030-01-01T00:00:00Z", "max_score": "10"})
    assert r.status_code == 403


def test_instructor_assignment_crud_in_own_offering_only(world, client_for):
    inst = client_for(world.instructor_cs)
    body = {"title": "A1", "instructions": "Do it", "due_at": "2030-01-01T00:00:00Z", "max_score": "10"}
    r = inst.post(url(f"offerings/{world.offering_cs.pk}/assignments/"), body)
    assert r.status_code == 201, r.content
    aid = r.json()["id"]
    assert audited("assignment.create")
    assert inst.patch(url(f"assignments/{aid}/"), {"title": "A1b"}).status_code == 200
    # another offering's instructor: out of scope -> 404, never 403 or data
    other = client_for(world.instructor_math)
    assert other.post(url(f"offerings/{world.offering_cs.pk}/assignments/"), body).status_code == 404
    assert other.patch(url(f"assignments/{aid}/"), {"title": "hack"}).status_code == 404
    assert other.get(url(f"assignments/{aid}/")).status_code == 404
    assert other.delete(url(f"assignments/{aid}/")).status_code == 404
    assert inst.delete(url(f"assignments/{aid}/")).status_code == 204


def test_assignment_with_submissions_cannot_be_deleted(world, client_for, assignment_cs):
    client_for(world.student).put(url(f"assignments/{assignment_cs.pk}/submission/"), {"answer_html": "<p>x</p>"})
    r = client_for(world.instructor_cs).delete(url(f"assignments/{assignment_cs.pk}/"))
    assert r.status_code == 409


def test_student_assignment_visibility_follows_enrolment(world, client_for, assignment_cs):
    assert client_for(world.student).get(url(f"assignments/{assignment_cs.pk}/")).status_code == 200
    assert client_for(world.student_other).get(url(f"assignments/{assignment_cs.pk}/")).status_code == 404
    assert client_for(world.student_other).get(
        url(f"offerings/{world.offering_cs.pk}/assignments/")).status_code == 404


# =========================================================================== submissions
def test_submission_sanitised_server_time_and_not_late(world, client_for, assignment_cs):
    target = url(f"assignments/{assignment_cs.pk}/submission/")
    # WP1 (D31): server-controlled keys in the body are rejected outright, not silently ignored.
    r = client_for(world.student).put(target, {
        "answer_html": "x", "submitted_at": "2000-01-01T00:00:00Z", "is_late": True,
        "student": str(world.student_other.pk)})
    assert r.status_code == 400
    assert set(r.json()["error"]["fields"]) == {"submitted_at", "is_late", "student"}
    assert not Submission.objects.exists()
    r = client_for(world.student).put(target, {"answer_html": '<p onclick="x()">hello</p><script>alert(1)</script>'})
    assert r.status_code == 201, r.content
    data = r.json()
    assert "script" not in data["answer_html_sanitised"] and "onclick" not in data["answer_html_sanitised"]
    assert data["is_late"] is False
    assert not data["submitted_at"].startswith("2000")  # client timestamp ignored
    sub = Submission.objects.get(pk=data["id"])
    assert sub.student_id == world.student.pk  # owner from the session, not the body
    assert "similarity_score" not in data


def test_late_submission_is_flagged_and_cannot_be_replaced(world, client_for, assignment_cs):
    Assignment.objects.filter(pk=assignment_cs.pk).update(due_at=timezone.now() - datetime.timedelta(hours=1))
    client = client_for(world.student)
    r = client.put(url(f"assignments/{assignment_cs.pk}/submission/"), {"answer_html": "<p>late</p>"})
    assert r.status_code == 201 and r.json()["is_late"] is True
    assert Submission.objects.get(pk=r.json()["id"]).is_late is True
    again = client.put(url(f"assignments/{assignment_cs.pk}/submission/"), {"answer_html": "<p>retry</p>"})
    assert again.status_code == 409


def test_resubmission_before_deadline_overwrites(world, client_for, assignment_cs):
    client = client_for(world.student)
    first = client.put(url(f"assignments/{assignment_cs.pk}/submission/"), {"answer_html": "<p>one</p>"})
    second = client.put(url(f"assignments/{assignment_cs.pk}/submission/"), {"answer_html": "<p>two</p>"})
    assert first.status_code == 201 and second.status_code == 200
    assert first.json()["id"] == second.json()["id"]
    assert Submission.objects.filter(assignment=assignment_cs).count() == 1


def test_submission_locked_once_graded(world, client_for, assignment_cs):
    client = client_for(world.student)
    client.put(url(f"assignments/{assignment_cs.pk}/submission/"), {"answer_html": "<p>one</p>"})
    Grade.objects.create(enrolment=enrolment(world.student, world.offering_cs), assessment_type="ASSIGNMENT",
                         assessment_id=assignment_cs.pk, score=10, graded_by=world.instructor_cs)
    r = client.put(url(f"assignments/{assignment_cs.pk}/submission/"), {"answer_html": "<p>two</p>"})
    assert r.status_code == 409


def test_submission_requires_open_offering(world, client_for, assignment_cs):
    world.offering_cs.status = "CLOSED"
    world.offering_cs.save()
    r = client_for(world.student).put(url(f"assignments/{assignment_cs.pk}/submission/"), {"answer_html": "<p>x</p>"})
    assert r.status_code == 409


def test_submission_idor(world, client_for, assignment_math, assignment_cs):
    mine = client_for(world.student).put(url(f"assignments/{assignment_math.pk}/submission/"),
                                         {"answer_html": "<p>mine</p>"}).json()
    other = client_for(world.student_other)
    # a classmate sees only their own (none yet) submission, never mine
    assert other.get(url(f"assignments/{assignment_math.pk}/submission/")).status_code == 404
    # students cannot list submissions at all
    assert other.get(url(f"assignments/{assignment_math.pk}/submissions/")).status_code == 403
    # a student not enrolled in the course cannot submit or read
    assert other.put(url(f"assignments/{assignment_cs.pk}/submission/"),
                     {"answer_html": "<p>x</p>"}).status_code == 404
    assert other.get(url(f"assignments/{assignment_cs.pk}/submission/")).status_code == 404
    # instructors of other courses get 404; own course staff see it
    assert client_for(world.instructor_cs).get(
        url(f"assignments/{assignment_math.pk}/submissions/")).status_code == 404
    r = client_for(world.instructor_math).get(url(f"assignments/{assignment_math.pk}/submissions/"))
    assert r.status_code == 200 and [row["id"] for row in r.json()["results"]] == [mine["id"]]
    # a student's own copy never carries similarity data
    assert "similarity_score" not in client_for(world.student).get(
        url(f"assignments/{assignment_math.pk}/submission/")).json()


def test_similarity_task_and_trigger(world, client_for, assignment_math, monkeypatch):
    for user in (world.student, world.student_other):
        client_for(user).put(url(f"assignments/{assignment_math.pk}/submission/"),
                             {"answer_html": "<p>the quick brown fox jumps over the lazy dog today</p>"})
    r = client_for(world.instructor_math).post(url(f"assignments/{assignment_math.pk}/similarity/"), {})
    assert r.status_code == 202  # eager Celery in tests
    scores = list(Submission.objects.filter(assignment=assignment_math).values_list("similarity_score", flat=True))
    assert scores == [Decimal("100.00")] * 2
    assert client_for(world.student).post(url(f"assignments/{assignment_math.pk}/similarity/"), {}).status_code == 403


# =========================================================================== quizzes and answer keys
def test_question_key_is_write_only_for_staff(world, client_for):
    inst = client_for(world.instructor_cs)
    quiz = inst.post(url(f"offerings/{world.offering_cs.pk}/quizzes/"), {"title": "Q", "time_limit": 5})
    assert quiz.status_code == 201
    qid_ = quiz.json()["id"]
    r = inst.post(url(f"quizzes/{qid_}/questions/"), {
        "type": "SHORT", "body": "Capital?", "answer_key": {"accepted": [SECRET], "case_sensitive": False}})
    assert r.status_code == 201, r.content
    assert r.json()["has_answer_key"] is True and "answer_key" not in r.json()
    assert SECRET not in inst.get(url(f"quizzes/{qid_}/questions/")).content.decode()
    assert SECRET not in client_for(world.hod_cs).get(url(f"quizzes/{qid_}/questions/")).content.decode()
    # key persists encrypted and is usable by the marker
    assert Question.objects.get(pk=r.json()["id"]).answer_key["accepted"] == [SECRET]
    # MCQ without options is rejected
    bad = inst.post(url(f"quizzes/{qid_}/questions/"), {"type": "MCQ", "body": "x", "answer_key": {"correct": [0]}})
    assert bad.status_code == 400


def test_student_cannot_use_staff_question_endpoints(world, client_for, quiz_cs):
    student = client_for(world.student)
    assert student.get(url(f"quizzes/{quiz_cs.pk}/questions/")).status_code == 403
    q = quiz_cs.questions.first()
    assert student.get(url(f"questions/{q.pk}/")).status_code == 403
    assert student.get(url(f"quizzes/{quiz_cs.pk}/attempts/")).status_code == 403
    assert student.patch(url(f"questions/{q.pk}/"), {"body": "x"}).status_code == 403


def test_no_serializer_exposes_the_answer_key():
    classes = [c for _, c in inspect.getmembers(assessment_serializers, inspect.isclass)
               if issubclass(c, drf_serializers.Serializer) and c.__module__ == assessment_serializers.__name__]
    assert classes
    for cls in classes:
        for name, field in cls().fields.items():
            assert "answer_key" not in name or field.write_only or name == "has_answer_key", f"{cls.__name__}.{name} is readable"
            assert "guidance" not in name
        meta = getattr(cls, "Meta", None)
        if meta is not None and getattr(meta, "model", None) is Question:
            assert "answer_key_enc" not in meta.fields


def test_attempt_start_does_not_leak_keys_and_enforces_rules(world, client_for, quiz_cs):
    student = client_for(world.student)
    r = student.post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {})
    assert r.status_code == 201, r.content
    text = r.content.decode()
    assert SECRET not in text and "correct" not in text and "accepted" not in text
    data = r.json()
    assert {q["type"] for q in data["questions"]} == {"MCQ", "TRUE_FALSE", "SHORT"}
    started = datetime.datetime.fromisoformat(data["started_at"])
    assert datetime.datetime.fromisoformat(data["deadline"]) - started == datetime.timedelta(minutes=10)
    assert "server_time" in data
    assert student.post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {}).status_code == 409  # one attempt only
    # not enrolled -> 404
    assert client_for(world.student_other).post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {}).status_code == 404
    # staff cannot attempt
    assert client_for(world.instructor_cs).post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {}).status_code == 403


def test_attempt_autosave_submit_and_auto_mark(world, client_for, quiz_cs):
    student = client_for(world.student)
    student.post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {})
    a = {qid(quiz_cs, "MCQ"): 1, qid(quiz_cs, "TRUE_FALSE"): True}
    assert student.patch(url(f"quizzes/{quiz_cs.pk}/attempt/"), {"answers": a}).status_code == 200
    r = student.post(url(f"quizzes/{quiz_cs.pk}/attempt/submit/"),
                     {"answers": {qid(quiz_cs, "SHORT"): f"  {SECRET.lower()} "}})
    assert r.status_code == 200, r.content
    assert r.json()["score"] == "100.00" and r.json()["submitted_at"]
    assert student.patch(url(f"quizzes/{quiz_cs.pk}/attempt/"), {"answers": a}).status_code == 409  # final
    assert student.get(url(f"quizzes/{quiz_cs.pk}/attempt/")).json()["score"] == "100.00"
    assert SECRET not in student.get(url(f"quizzes/{quiz_cs.pk}/attempt/")).content.decode().replace(
        SECRET.lower(), "")  # only the student's own (lower-cased) answer may appear


def test_wrong_answers_score_partially(world, client_for, quiz_cs):
    student = client_for(world.student)
    student.post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {})
    r = student.post(url(f"quizzes/{quiz_cs.pk}/attempt/submit/"),
                     {"answers": {qid(quiz_cs, "MCQ"): 0, qid(quiz_cs, "TRUE_FALSE"): True}})
    assert r.json()["score"] == "33.33"


def test_invalid_answers_rejected(world, client_for, quiz_cs):
    student = client_for(world.student)
    student.post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {})
    path = url(f"quizzes/{quiz_cs.pk}/attempt/")
    assert student.patch(path, {"answers": {"not-a-question": 1}}).status_code == 400
    assert student.patch(path, {"answers": {qid(quiz_cs, "MCQ"): 99}}).status_code == 400
    assert student.patch(path, {"answers": {qid(quiz_cs, "TRUE_FALSE"): "yes"}}).status_code == 400
    assert student.patch(path, {"answers": {"_marks": {"x": 1}}}).status_code == 400  # cannot forge marks


def test_quiz_submit_after_timeout_is_rejected(world, client_for, quiz_cs):
    student = client_for(world.student)
    student.post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {})
    student.patch(url(f"quizzes/{quiz_cs.pk}/attempt/"), {"answers": {qid(quiz_cs, "TRUE_FALSE"): True}})
    started = timezone.now() - datetime.timedelta(minutes=quiz_cs.time_limit, seconds=120)
    QuizAttempt.objects.filter(quiz=quiz_cs).update(started_at=started)
    late = {qid(quiz_cs, "MCQ"): 1, qid(quiz_cs, "SHORT"): SECRET}
    r = student.post(url(f"quizzes/{quiz_cs.pk}/attempt/submit/"), {"answers": late})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "quiz_time_expired"
    attempt = QuizAttempt.objects.get(quiz=quiz_cs)
    assert set(attempt.answers_json) == {qid(quiz_cs, "TRUE_FALSE")}  # late answers discarded
    assert attempt.submitted_at is not None and attempt.score == Decimal("33.33")


def test_quiz_answer_save_after_deadline_rejected_within_grace(world, client_for, quiz_cs):
    student = client_for(world.student)
    student.post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {})
    QuizAttempt.objects.filter(quiz=quiz_cs).update(
        started_at=timezone.now() - datetime.timedelta(minutes=quiz_cs.time_limit, seconds=5))
    r = student.patch(url(f"quizzes/{quiz_cs.pk}/attempt/"), {"answers": {qid(quiz_cs, "TRUE_FALSE"): True}})
    assert r.status_code == 409
    # still inside the 30 s grace: a final submit is accepted, but answers in its body are ignored
    r = student.post(url(f"quizzes/{quiz_cs.pk}/attempt/submit/"), {"answers": {qid(quiz_cs, "TRUE_FALSE"): True}})
    assert r.status_code == 200
    attempt = QuizAttempt.objects.get(quiz=quiz_cs)
    assert attempt.submitted_at is not None
    assert qid(quiz_cs, "TRUE_FALSE") not in attempt.answers_json


def test_attempts_are_private_and_staff_scoped(world, client_for, quiz_cs):
    client_for(world.student).post(url(f"quizzes/{quiz_cs.pk}/attempt/"), {})
    # classmates / outsiders never read it
    assert client_for(world.student_other).get(url(f"quizzes/{quiz_cs.pk}/attempt/")).status_code == 404
    assert client_for(world.instructor_math).get(url(f"quizzes/{quiz_cs.pk}/attempts/")).status_code == 404
    r = client_for(world.instructor_cs).get(url(f"quizzes/{quiz_cs.pk}/attempts/"))
    assert r.status_code == 200 and r.json()["count"] == 1
    assert SECRET not in r.content.decode()
    # staff have no "own attempt"
    assert client_for(world.instructor_cs).get(url(f"quizzes/{quiz_cs.pk}/attempt/")).status_code == 403


def test_essay_marking_and_question_lock(world, client_for):
    inst = client_for(world.instructor_cs)
    quiz = Quiz.objects.create(offering=world.offering_cs, title="E", time_limit=5)
    essay = Question.objects.create(quiz=quiz, type="ESSAY", body="Discuss", answer_key=None)
    tf = Question.objects.create(quiz=quiz, type="TRUE_FALSE", body="T?", answer_key={"correct": True})
    student = client_for(world.student)
    student.post(url(f"quizzes/{quiz.pk}/attempt/"), {})
    r = student.post(url(f"quizzes/{quiz.pk}/attempt/submit/"),
                     {"answers": {str(essay.pk): "My essay", str(tf.pk): True}})
    assert r.json()["score"] is None  # essay pending
    attempt = QuizAttempt.objects.get(quiz=quiz)
    assert student.post(url(f"attempts/{attempt.pk}/mark/"), {str(essay.pk): 1}).status_code == 403
    assert client_for(world.instructor_math).post(
        url(f"attempts/{attempt.pk}/mark/"), {str(essay.pk): 1}).status_code == 404
    assert inst.post(url(f"attempts/{attempt.pk}/mark/"), {str(tf.pk): 0}).status_code == 400  # auto-marked type
    m = inst.post(url(f"attempts/{attempt.pk}/mark/"), {str(essay.pk): 1})
    assert m.status_code == 200 and m.json()["score"] == "100.00"
    assert audited("quiz_attempt.mark")
    # questions are frozen once an attempt exists
    assert inst.patch(url(f"questions/{essay.pk}/"), {"body": "changed"}).status_code == 409
    assert inst.delete(url(f"questions/{tf.pk}/")).status_code == 409
    assert inst.post(url(f"quizzes/{quiz.pk}/questions/"), {"type": "TRUE_FALSE", "body": "n",
                                                            "answer_key": {"correct": False}}).status_code == 409
    assert inst.patch(url(f"quizzes/{quiz.pk}/"), {"time_limit": 99}).status_code == 409


# =========================================================================== grades workflow
def make_both_roles(world):
    """Instructor who is also HoD of CS: the case where the SoD rule actually matters."""
    grant_role(user=world.instructor_cs, role_code="HOD", scope_type=ScopeType.DEPARTMENT,
               scope_id=world.dept_cs.pk, granted_by=world.sysadmin)


def enter(client, world, score="40", atype="FINAL", aid=None, student=None):
    e = enrolment(student or world.student, world.offering_cs)
    return client.post(url(f"offerings/{world.offering_cs.pk}/grades/"), {
        "enrolment_id": str(e.pk), "assessment_type": atype,
        "assessment_id": str(aid or world.offering_cs.pk), "score": score})


def test_enter_grade_rules(world, client_for, assignment_cs):
    inst = client_for(world.instructor_cs)
    r = enter(inst, world)
    assert r.status_code == 201, r.content
    g = Grade.objects.get(pk=r.json()["id"])
    assert g.status == "DRAFT" and g.graded_by_id == world.instructor_cs.pk
    h = GradeHistory.objects.get(grade=g)
    assert h.old_score is None and h.reason == "initial entry"
    assert enter(inst, world).status_code == 409  # duplicate
    assert enter(inst, world, score="101", atype="QUIZ", aid=quiz_id(world)).status_code == 400
    assert enter(inst, world, score="51", atype="ASSIGNMENT", aid=assignment_cs.pk).status_code == 400
    assert enter(inst, world, score="50", atype="ASSIGNMENT", aid=assignment_cs.pk).status_code == 201
    assert enter(inst, world, score="10", atype="ASSIGNMENT", aid=world.offering_cs.pk,
                 student=world.student).status_code in (400, 409)
    # another offering's instructor / student / HoD cannot enter
    assert client_for(world.instructor_math).post(
        url(f"offerings/{world.offering_cs.pk}/grades/"), {}).status_code == 404
    assert enter(client_for(world.student), world).status_code == 403
    assert enter(client_for(world.hod_cs), world).status_code == 403


def quiz_id(world):
    return Quiz.objects.create(offering=world.offering_cs, title="Q", time_limit=5).pk


def full_publish(world, client_for):
    inst, hod = client_for(world.instructor_cs), client_for(world.hod_cs)
    gid = enter(inst, world, "70").json()["id"]
    assert inst.post(url(f"grades/{gid}/submit/"), {}).status_code == 200
    assert hod.post(url(f"grades/{gid}/approve/"), {}).status_code == 200
    assert inst.post(url(f"grades/{gid}/publish/"), {}).status_code == 200
    return gid


def test_full_workflow_audited_and_student_sees_only_published(world, client_for):
    inst, hod, student = client_for(world.instructor_cs), client_for(world.hod_cs), client_for(world.student)
    gid = enter(inst, world, "70").json()["id"]
    assert student.get(url("my/grades/")).json()["count"] == 0  # DRAFT hidden
    inst.post(url(f"grades/{gid}/submit/"), {})
    assert student.get(url("my/grades/")).json()["count"] == 0  # SUBMITTED hidden
    assert inst.post(url(f"grades/{gid}/publish/"), {}).status_code == 409  # cannot skip approval
    assert hod.post(url(f"grades/{gid}/approve/"), {}).status_code == 200
    assert student.get(url("my/grades/")).json()["count"] == 0  # APPROVED hidden
    assert Grade.objects.get(pk=gid).approved_by_id == world.hod_cs.pk
    assert hod.post(url(f"grades/{gid}/publish/"), {}).status_code == 403  # HoD does not publish
    assert inst.post(url(f"grades/{gid}/publish/"), {}).status_code == 200
    mine = student.get(url("my/grades/")).json()
    assert mine["count"] == 1 and mine["results"][0]["score"] == "70.00"
    assert "graded_by" not in mine["results"][0] and "approved_by" not in mine["results"][0]
    for action in ("grade.enter", "grade.submit", "grade.approve", "grade.publish"):
        assert audited(action), action
    # students cannot browse the gradebook or other students' grades
    assert student.get(url(f"offerings/{world.offering_cs.pk}/grades/")).status_code == 403
    assert client_for(world.student_other).get(url("my/grades/")).json()["count"] == 0


def test_self_approval_blocked(world, client_for):
    make_both_roles(world)
    both = client_for(world.instructor_cs)
    gid = enter(both, world, "55").json()["id"]
    both.post(url(f"grades/{gid}/submit/"), {})
    r = both.post(url(f"grades/{gid}/approve/"), {})
    assert r.status_code == 403 and r.json()["error"]["code"] == "sod_violation"
    g = Grade.objects.get(pk=gid)
    assert g.status == "SUBMITTED" and g.approved_by_id is None
    assert AuditLog.objects.filter(action="grade.approve", outcome="DENIED").exists()
    # bulk approve of own grade is blocked and rolls back
    assert both.post(url(f"offerings/{world.offering_cs.pk}/grades/bulk/approve/"),
                     {"ids": [gid]}).status_code == 403
    assert Grade.objects.get(pk=gid).status == "SUBMITTED"
    # DB backstop
    from django.db import IntegrityError, transaction
    g.status, g.approved_by = "APPROVED", world.instructor_cs
    with pytest.raises(IntegrityError), transaction.atomic():
        g.save()


def test_hod_cannot_edit_scores_and_instructor_cannot_approve(world, client_for):
    inst, hod = client_for(world.instructor_cs), client_for(world.hod_cs)
    gid = enter(inst, world).json()["id"]
    assert hod.patch(url(f"grades/{gid}/"), {"score": "99", "reason": "nice"}).status_code == 403
    inst.post(url(f"grades/{gid}/submit/"), {})
    assert inst.post(url(f"grades/{gid}/approve/"), {}).status_code == 403
    assert client_for(world.student).post(url(f"grades/{gid}/approve/"), {}).status_code == 403
    # out-of-scope HoD-like actors get 404
    assert client_for(world.instructor_math).post(url(f"grades/{gid}/submit/"), {}).status_code == 404


def if_match(client, gid) -> dict:
    """The If-Match header for the grade's current version (read through GET, as the SPA does, D35)."""
    return {"HTTP_IF_MATCH": client.get(url(f"grades/{gid}/"))["ETag"]}


def test_draft_edit_requires_reason_and_writes_history(world, client_for):
    inst = client_for(world.instructor_cs)
    gid = enter(inst, world, "40").json()["id"]
    hdr = if_match(inst, gid)
    assert inst.patch(url(f"grades/{gid}/"), {"score": "45"}, **hdr).status_code == 400  # reason required
    assert inst.patch(url(f"grades/{gid}/"), {"score": "45", "reason": ""}, **hdr).status_code == 400
    assert inst.patch(url(f"grades/{gid}/"), {"score": "45", "reason": "recheck"}, **hdr).status_code == 200
    rows = list(GradeHistory.objects.filter(grade_id=gid).order_by("changed_at"))
    assert [r.new_score for r in rows] == [Decimal("40.00"), Decimal("45.00")]
    assert rows[-1].old_score == Decimal("40.00") and rows[-1].reason == "recheck"
    hist = inst.get(url(f"grades/{gid}/history/"))
    assert hist.status_code == 200 and hist.json()["count"] == 2
    assert client_for(world.student).get(url(f"grades/{gid}/history/")).status_code == 403
    assert client_for(world.instructor_math).get(url(f"grades/{gid}/history/")).status_code == 404
    # a SUBMITTED grade is no longer editable
    inst.post(url(f"grades/{gid}/submit/"), {})
    assert inst.patch(url(f"grades/{gid}/"), {"score": "50", "reason": "x"},
                      **if_match(inst, gid)).status_code == 409


def test_return_requires_reason_and_reopens_draft(world, client_for):
    inst, hod = client_for(world.instructor_cs), client_for(world.hod_cs)
    gid = enter(inst, world).json()["id"]
    inst.post(url(f"grades/{gid}/submit/"), {})
    assert hod.post(url(f"grades/{gid}/return/"), {}).status_code == 400
    assert hod.post(url(f"grades/{gid}/return/"), {"reason": "check marks"}).status_code == 200
    assert Grade.objects.get(pk=gid).status == "DRAFT" and audited("grade.return")


def test_published_grade_cannot_be_edited_directly(world, client_for):
    gid = full_publish(world, client_for)
    inst = client_for(world.instructor_cs)
    r = inst.patch(url(f"grades/{gid}/"), {"score": "99", "reason": "sneaky"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "published_immutable"
    assert Grade.objects.get(pk=gid).score == Decimal("70.00")
    assert inst.post(url(f"grades/{gid}/submit/"), {}).status_code == 409
    assert client_for(world.hod_cs).post(url(f"grades/{gid}/approve/"), {}).status_code == 409


def test_bulk_is_all_or_nothing_and_scoped(world, client_for):
    inst, hod = client_for(world.instructor_cs), client_for(world.hod_cs)
    ids = [enter(inst, world, "60", student=world.student).json()["id"]]
    other_offering = Enrolment.objects.get(user=world.student, offering=world.offering_math)
    foreign = Grade.objects.create(enrolment=other_offering, assessment_type="FINAL",
                                   assessment_id=world.offering_math.pk, score=1, graded_by=world.instructor_math)
    bulk = url(f"offerings/{world.offering_cs.pk}/grades/bulk/submit/")
    assert inst.post(bulk, {"ids": ids + [str(foreign.pk)]}).status_code == 404  # foreign id: nothing happens
    assert Grade.objects.get(pk=ids[0]).status == "DRAFT"
    assert inst.post(bulk, {"ids": ids}).status_code == 200
    assert hod.post(url(f"offerings/{world.offering_cs.pk}/grades/bulk/approve/"), {"ids": ids}).status_code == 200
    assert inst.post(url(f"offerings/{world.offering_cs.pk}/grades/bulk/publish/"), {"ids": ids}).status_code == 200
    assert Grade.objects.get(pk=ids[0]).status == "PUBLISHED"
    assert inst.post(bulk, {"ids": []}).status_code == 400


def test_hod_queue_lists_submitted_in_scope_only(world, client_for):
    inst = client_for(world.instructor_cs)
    gid = enter(inst, world).json()["id"]
    inst.post(url(f"grades/{gid}/submit/"), {})
    math = Grade.objects.create(enrolment=Enrolment.objects.get(user=world.student, offering=world.offering_math),
                                assessment_type="FINAL", assessment_id=world.offering_math.pk, score=5,
                                status="SUBMITTED", graded_by=world.instructor_math)
    r = client_for(world.hod_cs).get(url("grades/"), {"status": "SUBMITTED"})
    ids = {row["id"] for row in r.json()["results"]}
    assert ids == {gid} and str(math.pk) not in ids
    assert client_for(world.student).get(url("grades/")).status_code == 403


# =========================================================================== appeals / corrections
def test_appeal_decided_updates_score_with_history_and_audit(world, client_for):
    gid = full_publish(world, client_for)
    student, hod = client_for(world.student), client_for(world.hod_cs)
    assert student.post(url("grade-requests/"), {"grade_id": gid, "kind": "APPEAL", "reason": "x",
                                                 "requested_by": str(world.hod_cs.pk)}).status_code == 400  # D31
    r = student.post(url("grade-requests/"), {"grade_id": gid, "kind": "APPEAL", "reason": "Marking error",
                                              "proposed_score": "99"})
    assert r.status_code == 201, r.content
    req = GradeChangeRequest.objects.get(pk=r.json()["id"])
    assert req.requested_by_id == world.student.pk and req.proposed_score is None
    assert student.post(url("grade-requests/"), {"grade_id": gid, "kind": "APPEAL", "reason": "again"}
                        ).status_code == 409  # one open appeal
    assert client_for(world.student_other).get(url("grade-requests/")).json()["count"] == 0
    assert client_for(world.student_other).post(url("grade-requests/"), {
        "grade_id": gid, "kind": "APPEAL", "reason": "not mine"}).status_code == 404
    assert student.post(url(f"grade-requests/{req.pk}/decide/"),
                        {"decision": "APPROVED", "note": "x", "final_score": "100"}).status_code == 403
    assert hod.post(url(f"grade-requests/{req.pk}/decide/"), {"decision": "APPROVED", "note": "ok"}
                    ).status_code == 400  # appeal needs a final score
    d = hod.post(url(f"grade-requests/{req.pk}/decide/"),
                 {"decision": "APPROVED", "note": "Re-marked", "final_score": "75"})
    assert d.status_code == 200, d.content
    g = Grade.objects.get(pk=gid)
    assert g.score == Decimal("75.00") and g.status == "PUBLISHED"
    last = GradeHistory.objects.filter(grade=g).order_by("changed_at").last()
    assert last.old_score == Decimal("70.00") and last.new_score == Decimal("75.00")
    assert last.changed_by_id == world.hod_cs.pk and "Marking error" in last.reason and "Re-marked" in last.reason
    assert audited("grade.change")
    assert hod.post(url(f"grade-requests/{req.pk}/decide/"),
                    {"decision": "REJECTED", "note": "again"}).status_code == 409


def test_appeal_rules(world, client_for):
    inst, student = client_for(world.instructor_cs), client_for(world.student)
    gid = enter(inst, world).json()["id"]
    body = {"grade_id": gid, "kind": "APPEAL", "reason": "unfair"}
    assert student.post(url("grade-requests/"), body).status_code == 409  # not published yet
    gid = full_publish_existing(world, client_for, gid)
    Grade.objects.filter(pk=gid).update(updated_at=timezone.now() - datetime.timedelta(days=15))
    assert student.post(url("grade-requests/"), body).status_code == 409  # window closed
    assert student.post(url("grade-requests/"), {**body, "kind": "CORRECTION", "proposed_score": "60"}
                        ).status_code == 403  # students may only appeal


def full_publish_existing(world, client_for, gid):
    client_for(world.instructor_cs).post(url(f"grades/{gid}/submit/"), {})
    client_for(world.hod_cs).post(url(f"grades/{gid}/approve/"), {})
    client_for(world.instructor_cs).post(url(f"grades/{gid}/publish/"), {})
    return gid


def test_correction_request_and_separation_of_duties(world, client_for):
    gid = full_publish(world, client_for)
    inst, hod = client_for(world.instructor_cs), client_for(world.hod_cs)
    assert inst.post(url("grade-requests/"), {"grade_id": gid, "kind": "CORRECTION", "reason": "typo"}
                     ).status_code == 400  # proposed score required
    assert client_for(world.instructor_math).post(url("grade-requests/"), {
        "grade_id": gid, "kind": "CORRECTION", "reason": "typo", "proposed_score": "80"}).status_code == 404
    r = inst.post(url("grade-requests/"), {"grade_id": gid, "kind": "CORRECTION", "reason": "typo",
                                           "proposed_score": "80"})
    assert r.status_code == 201, r.content
    rid = r.json()["id"]
    assert hod.get(url("grade-requests/")).json()["count"] == 1
    # the grader, even holding the HoD role, cannot decide a request about their own grade
    make_both_roles(world)
    own = client_for(world.instructor_cs).post(url(f"grade-requests/{rid}/decide/"),
                                               {"decision": "APPROVED", "note": "self"})
    assert own.status_code == 403 and own.json()["error"]["code"] == "sod_violation"
    assert Grade.objects.get(pk=gid).score == Decimal("70.00")
    ok = hod.post(url(f"grade-requests/{rid}/decide/"), {"decision": "APPROVED", "note": "confirmed"})
    assert ok.status_code == 200 and Grade.objects.get(pk=gid).score == Decimal("80.00")


def test_rejected_request_leaves_score_untouched(world, client_for):
    gid = full_publish(world, client_for)
    student, hod = client_for(world.student), client_for(world.hod_cs)
    rid = student.post(url("grade-requests/"), {"grade_id": gid, "kind": "APPEAL", "reason": "r"}).json()["id"]
    d = hod.post(url(f"grade-requests/{rid}/decide/"), {"decision": "REJECTED", "note": "no grounds"})
    assert d.status_code == 200 and d.json()["status"] == "REJECTED"
    assert Grade.objects.get(pk=gid).score == Decimal("70.00")
    assert GradeHistory.objects.filter(grade_id=gid).count() == 1
    assert json.dumps(d.json()).find("graded_by") == -1
