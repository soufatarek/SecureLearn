"""Regression tests for issues found in the architect's cross-package security review.

F1 conflict of interest: a person who is both a student and staff (design: "a PhD student who also
   teaches") must never grade, approve, publish, decide on or mark their OWN record.
F2 registrar may edit sensitive profiles only of accounts whose roles they could grant.
F3 every 403 lands in the audit log exactly once.
F4 a data-subject erasure cannot remove the last active SYSADMIN.
"""

from decimal import Decimal

import pytest
from django.utils import timezone

from apps.academics.models import Enrolment, RoleInCourse
from apps.accounts.models import UserProfile
from apps.assessment.models import AssessmentType, Grade, GradeStatus, Question, Quiz, QuizAttempt
from apps.audit.models import AuditLog, Outcome
from apps.delivery.models import Attendance
from apps.privacy.models import DataSubjectRequest, DsrType
from apps.rbac.models import ScopeType, UserRole
from apps.rbac.services import grant_role

pytestmark = pytest.mark.django_db
API = "/api/v1"


@pytest.fixture
def student_coordinator(world):
    """world.student (enrolled in CS101) also coordinates the CS department as INSTRUCTOR."""
    grant_role(user=world.student, role_code="INSTRUCTOR", scope_type=ScopeType.DEPARTMENT,
               scope_id=world.dept_cs.pk, granted_by=world.registrar)
    return world.student


def _assert_sod(res):
    assert res.status_code == 403, res.content
    assert res.json()["error"]["code"] == "sod_violation"


def _own_enrolment(world):
    return Enrolment.objects.get(user=world.student, offering=world.offering_cs)


# --------------------------------------------------------------------------- F1
def test_student_staff_cannot_enter_own_grade(world, client_for, student_coordinator):
    res = client_for(student_coordinator).post(f"{API}/assessment/offerings/{world.offering_cs.pk}/grades/", {
        "enrolment_id": str(_own_enrolment(world).pk), "assessment_type": "FINAL",
        "assessment_id": str(world.offering_cs.pk), "score": "99.00"})
    assert res.status_code == 403 and res.json()["error"]["code"] == "sod_violation"
    assert not Grade.objects.filter(enrolment__user=world.student).exists()
    assert AuditLog.objects.filter(action="grade.enter", outcome=Outcome.DENIED, actor=world.student).exists()


def test_student_staff_cannot_submit_or_publish_own_grade(world, client_for, student_coordinator):
    grade = Grade.objects.create(enrolment=_own_enrolment(world), assessment_type=AssessmentType.FINAL,
                                 assessment_id=world.offering_cs.pk, score=Decimal("40"),
                                 graded_by=world.instructor_cs)
    c = client_for(student_coordinator)
    _assert_sod(c.post(f"{API}/assessment/grades/{grade.pk}/submit/", {}))
    _assert_sod(c.patch(f"{API}/assessment/grades/{grade.pk}/", {"score": "100.00", "reason": "x"}))
    Grade.objects.filter(pk=grade.pk).update(status=GradeStatus.APPROVED, approved_by=world.hod_cs)
    _assert_sod(c.post(f"{API}/assessment/grades/{grade.pk}/publish/", {}))
    grade.refresh_from_db()
    assert grade.status == GradeStatus.APPROVED and grade.score == Decimal("40")


def test_instructor_can_still_grade_other_students(world, client_for, student_coordinator):
    res = client_for(world.instructor_cs).post(f"{API}/assessment/offerings/{world.offering_cs.pk}/grades/", {
        "enrolment_id": str(_own_enrolment(world).pk), "assessment_type": "FINAL",
        "assessment_id": str(world.offering_cs.pk), "score": "55.00"})
    assert res.status_code == 201


def test_cannot_mark_own_attendance(world, client_for, student_coordinator):
    res = client_for(student_coordinator).post(f"{API}/delivery/offerings/{world.offering_cs.pk}/attendance/", {
        "session_date": timezone.now().date().isoformat(),
        "records": [{"user_id": str(world.student.pk), "status": "PRESENT"}]})
    _assert_sod(res)
    assert AuditLog.objects.filter(action="attendance.record", outcome=Outcome.DENIED,
                                   actor=world.student).count() == 1  # audited exactly once
    assert not AuditLog.objects.filter(action="authz.denied.exception").exists()
    assert not Attendance.objects.filter(user=world.student).exists()


def test_cannot_mark_own_quiz_attempt(world, client_for, student_coordinator):
    quiz = Quiz.objects.create(offering=world.offering_cs, title="Q", time_limit=5)
    essay = Question.objects.create(quiz=quiz, type="ESSAY", body="Discuss", answer_key=None)
    attempt = QuizAttempt.objects.create(quiz=quiz, student=world.student, answers_json={str(essay.pk): "x"},
                                         submitted_at=timezone.now())
    res = client_for(student_coordinator).post(f"{API}/assessment/attempts/{attempt.pk}/mark/", {str(essay.pk): 1})
    _assert_sod(res)
    attempt.refresh_from_db()
    assert attempt.score is None
    assert AuditLog.objects.filter(action="quiz.attempt.mark", outcome=Outcome.DENIED).count() == 1


def test_grants_api_refuses_instructor_grant_to_enrolled_student(world, client_for):
    res = client_for(world.registrar).post(f"{API}/rbac/grants/", {
        "user_id": str(world.student.pk), "role": "INSTRUCTOR", "scope_type": "COURSE",
        "scope_id": str(world.offering_cs.pk)})
    assert res.status_code == 409
    assert not UserRole.objects.filter(user=world.student, role__code="INSTRUCTOR").exists()


def test_grants_api_keeps_roster_mirror_in_step(world, client_for):
    c = client_for(world.registrar)
    res = c.post(f"{API}/rbac/grants/", {
        "user_id": str(world.student_other.pk), "role": "INSTRUCTOR", "scope_type": "COURSE",
        "scope_id": str(world.offering_cs.pk)})
    assert res.status_code == 201, res.json()
    roster = Enrolment.objects.get(user=world.student_other, offering=world.offering_cs)
    assert roster.role_in_course == RoleInCourse.INSTRUCTOR and roster.status == "ACTIVE"
    assert c.post(f"{API}/rbac/grants/{res.json()['id']}/revoke/", {}).status_code == 200
    roster.refresh_from_db()
    assert roster.status == "WITHDRAWN"


# --------------------------------------------------------------------------- F2
def test_registrar_cannot_edit_sensitive_profile_of_auditor(world, client_for):
    UserProfile.objects.create(user=world.auditor, phone="+20 1")
    res = client_for(world.registrar).patch(f"{API}/admin/users/{world.auditor.pk}/profile/", {"phone": "+20 2"})
    assert res.status_code == 403
    assert UserProfile.objects.get(user=world.auditor).phone == "+20 1"


def test_registrar_can_edit_student_profile(world, client_for):
    UserProfile.objects.create(user=world.student, phone="+20 1")
    res = client_for(world.registrar).patch(f"{API}/admin/users/{world.student.pk}/profile/", {"phone": "+20 3"})
    assert res.status_code == 200
    assert UserProfile.objects.get(user=world.student).phone == "+20 3"


# --------------------------------------------------------------------------- F3
@pytest.mark.urls("apps.core.tests.urls")
def test_unaudited_403_is_audited_by_handler(world, client_for):
    res = client_for(world.instructor_cs).post("/probe/scope-deny/", {})
    assert res.status_code == 403
    assert AuditLog.objects.filter(action="authz.denied.exception", outcome=Outcome.DENIED,
                                   actor=world.instructor_cs).count() == 1


@pytest.mark.urls("apps.core.tests.urls")
def test_self_audited_403_is_not_duplicated(world, client_for):
    assert client_for(world.instructor_cs).post("/probe/audited-deny/", {}).status_code == 403
    assert AuditLog.objects.filter(action="probe.denied").count() == 1
    assert not AuditLog.objects.filter(action="authz.denied.exception").exists()


# --------------------------------------------------------------------------- F4
def test_erasure_cannot_remove_last_sysadmin(world, client_for):
    dsr = DataSubjectRequest.objects.create(user=world.sysadmin, type=DsrType.ERASURE)
    res = client_for(world.registrar).post(f"{API}/privacy/dsr/{dsr.pk}/process/", {"status": "COMPLETED"})
    assert res.status_code == 409
    world.sysadmin.refresh_from_db()
    assert world.sysadmin.status == "ACTIVE"


# --------------------------------------------------------------------------- D20 gap: DEPARTMENT-scope staff who study
def _second_cs_offering(world):
    from apps.academics.models import CourseOffering

    return CourseOffering.objects.create(course=world.course_cs, term=world.term, section="B", status="OPEN")


def _assessments(offering):
    from datetime import timedelta

    from apps.assessment.models import Assignment, Submission

    assignment = Assignment.objects.create(offering=offering, title="A", instructions="x",
                                           due_at=timezone.now() + timedelta(days=3), max_score=Decimal("100"))
    quiz = Quiz.objects.create(offering=offering, title="Q", time_limit=5)
    question = Question.objects.create(quiz=quiz, type="SHORT", body="2+2?", answer_key={"accepted": ["4"]})
    return assignment, quiz, question, Submission


def test_dept_instructor_who_is_student_cannot_use_staff_views_on_own_offering(world, client_for, student_coordinator):
    assignment, quiz, question, Submission = _assessments(world.offering_cs)
    Submission.objects.create(assignment=assignment, student=world.student_other, answer_html_sanitised="x")
    QuizAttempt.objects.create(quiz=quiz, student=world.student_other)
    c = client_for(student_coordinator)
    off = world.offering_cs.pk
    assert c.get(f"{API}/assessment/assignments/{assignment.pk}/submissions/").status_code == 404
    assert c.get(f"{API}/assessment/quizzes/{quiz.pk}/questions/").status_code == 404
    assert c.get(f"{API}/assessment/questions/{question.pk}/").status_code == 404
    assert c.get(f"{API}/assessment/quizzes/{quiz.pk}/attempts/").status_code == 404
    assert c.get(f"{API}/assessment/offerings/{off}/grades/").status_code == 404
    _assert_sod(c.patch(f"{API}/assessment/assignments/{assignment.pk}/", {"due_at": "2099-01-01T00:00:00Z"}))
    _assert_sod(c.post(f"{API}/assessment/quizzes/{quiz.pk}/questions/", {
        "type": "SHORT", "body": "new", "answer_key": {"accepted": ["k"]}}))
    _assert_sod(c.patch(f"{API}/assessment/questions/{question.pk}/", {"body": "changed"}))
    assignment.refresh_from_db()
    assert assignment.due_at.year != 2099
    assert Question.objects.filter(quiz=quiz).count() == 1


def test_dept_instructor_who_is_student_sees_no_own_grade_or_history(world, client_for, student_coordinator):
    grade = Grade.objects.create(enrolment=_own_enrolment(world), assessment_type=AssessmentType.FINAL,
                                 assessment_id=world.offering_cs.pk, score=Decimal("40"),
                                 graded_by=world.instructor_cs)
    c = client_for(student_coordinator)
    assert c.get(f"{API}/assessment/grades/{grade.pk}/history/").status_code == 404
    queue = c.get(f"{API}/assessment/grades/?status=DRAFT")
    assert queue.status_code == 200
    assert str(grade.pk) not in str(queue.content)


def test_dept_instructor_who_is_student_keeps_staff_access_elsewhere_in_department(world, client_for,
                                                                                    student_coordinator):
    other = _second_cs_offering(world)
    assignment, quiz, question, _ = _assessments(other)
    c = client_for(student_coordinator)
    assert c.get(f"{API}/assessment/assignments/{assignment.pk}/submissions/").status_code == 200
    assert c.get(f"{API}/assessment/quizzes/{quiz.pk}/questions/").status_code == 200
    assert c.get(f"{API}/assessment/quizzes/{quiz.pk}/attempts/").status_code == 200
    assert c.get(f"{API}/assessment/offerings/{other.pk}/grades/").status_code == 200
    res = c.patch(f"{API}/assessment/assignments/{assignment.pk}/", {"due_at": "2099-01-01T00:00:00Z"})
    assert res.status_code == 200, res.content


def test_dept_instructor_who_is_student_keeps_student_endpoints_on_own_offering(world, client_for,
                                                                                student_coordinator):
    assignment, quiz, question, _ = _assessments(world.offering_cs)
    c = client_for(student_coordinator)
    assert c.get(f"{API}/assessment/offerings/{world.offering_cs.pk}/assignments/").status_code == 200
    assert c.get(f"{API}/assessment/assignments/{assignment.pk}/").status_code == 200
    assert c.put(f"{API}/assessment/assignments/{assignment.pk}/submission/",
                 {"answer_html": "<p>mine</p>"}).status_code in (200, 201)
    assert c.get(f"{API}/assessment/my/grades/").status_code == 200


# --------------------------------------------------------------------------- D25: student rule at every scope
def _course_world(world, offering):
    """A classmate's private data and staff-only content in ``offering`` (student_other is the classmate)."""
    from types import SimpleNamespace

    from apps.assessment.models import GradeChangeRequest
    from apps.delivery.models import Announcement, ContentItem, ForumPost, Module

    classmate_enr, _ = Enrolment.objects.get_or_create(user=world.student_other, offering=offering)
    grade = Grade.objects.create(enrolment=classmate_enr, assessment_type=AssessmentType.FINAL,
                                 assessment_id=offering.pk, score=Decimal("55"), graded_by=world.instructor_cs,
                                 approved_by=world.hod_cs, status=GradeStatus.PUBLISHED)
    GradeChangeRequest.objects.create(grade=grade, kind="APPEAL", requested_by=world.student_other,
                                      reason="private circumstances")
    today = timezone.now().date()  # the server's (UTC) date; local date.today() reads as "future" near midnight
    Attendance.objects.create(offering=offering, user=world.student_other, session_date=today, status="ABSENT")
    secret = Module.objects.create(offering=offering, title="SECRET-SOLUTIONS", published=False, order_index=9)
    module = Module.objects.create(offering=offering, title="Week 1", published=True, order_index=1)
    item = ContentItem.objects.create(module=module, type="PAGE", title="Notes", body_html_sanitised="<p>x</p>")
    announcement = Announcement.objects.create(offering=offering, author=world.hod_cs, body_sanitised="Exam moved")
    post = ForumPost.objects.create(offering=offering, author=world.student_other, body_sanitised="my question")
    return SimpleNamespace(offering=offering, grade=grade, today=today, secret=secret, module=module, item=item,
                           announcement=announcement, post=post)


def _denied(actor, action):
    return AuditLog.objects.filter(actor=actor, action=action, outcome=Outcome.DENIED).count()


def test_student_coordinator_has_no_staff_permission_on_own_offering(world, client_for, student_coordinator):
    from apps.assessment.models import GradeChangeRequest
    from apps.delivery.models import Announcement, ContentItem, ForumPost, Module

    w = _course_world(world, world.offering_cs)
    off = w.offering.pk
    c = client_for(student_coordinator)

    # assessment: classmates' appeals invisible; a correction on a classmate's grade is an audited 403
    listing = c.get(f"{API}/assessment/grade-requests/")
    assert listing.status_code == 200 and b"private circumstances" not in listing.content
    res = c.post(f"{API}/assessment/grade-requests/", {"grade_id": str(w.grade.pk), "kind": "CORRECTION",
                                                       "reason": "lower it", "proposed_score": "10"})
    _assert_sod(res)
    assert _denied(student_coordinator, "grade_request.correction") == 1
    assert not GradeChangeRequest.objects.filter(kind="CORRECTION").exists()

    # attendance: own rows only; marking classmates is an audited 403
    Attendance.objects.create(offering=w.offering, user=world.student, session_date=w.today, status="PRESENT")
    att = c.get(f"{API}/delivery/offerings/{off}/attendance/")
    assert att.status_code == 200
    assert [r["user_id"] for r in att.json()["results"]] == [str(world.student.pk)]
    _assert_sod(c.post(f"{API}/delivery/offerings/{off}/attendance/", {
        "session_date": str(w.today), "records": [{"user_id": str(world.student_other.pk), "status": "PRESENT"}]}))
    assert _denied(student_coordinator, "attendance.record") == 1
    assert Attendance.objects.get(user=world.student_other, offering=w.offering).status == "ABSENT"

    # content: unpublished modules stay hidden; no content writes
    mods = c.get(f"{API}/delivery/offerings/{off}/modules/")
    assert mods.status_code == 200 and b"SECRET-SOLUTIONS" not in mods.content and b"Week 1" in mods.content
    assert c.get(f"{API}/delivery/modules/{w.secret.pk}/items/").status_code == 404
    _assert_sod(c.post(f"{API}/delivery/offerings/{off}/modules/", {"title": "x", "order_index": 1}))
    assert _denied(student_coordinator, "module.create") == 1
    _assert_sod(c.patch(f"{API}/delivery/modules/{w.module.pk}/", {"title": "hijacked"}))
    _assert_sod(c.post(f"{API}/delivery/modules/{w.module.pk}/items/", {"type": "PAGE", "title": "x"}))
    _assert_sod(c.patch(f"{API}/delivery/items/{w.item.pk}/", {"title": "hijacked"}))
    _assert_sod(c.delete(f"{API}/delivery/items/{w.item.pk}/"))
    assert Module.objects.filter(offering=w.offering).count() == 2
    assert ContentItem.objects.get(pk=w.item.pk).title == "Notes"

    # announcements and forum moderation
    _assert_sod(c.post(f"{API}/delivery/offerings/{off}/announcements/", {"body_sanitised": "fake"}))
    _assert_sod(c.patch(f"{API}/delivery/announcements/{w.announcement.pk}/", {"body_sanitised": "fake"}))
    _assert_sod(c.delete(f"{API}/delivery/announcements/{w.announcement.pk}/"))
    assert Announcement.objects.get(pk=w.announcement.pk).body_sanitised == "Exam moved"
    _assert_sod(c.delete(f"{API}/delivery/forum/{w.post.pk}/"))
    assert _denied(student_coordinator, "forum.moderate_delete") == 1
    assert ForumPost.objects.filter(pk=w.post.pk).exists()


def test_student_coordinator_keeps_student_view_of_own_offering(world, client_for, student_coordinator):
    from apps.assessment.models import GradeChangeRequest

    w = _course_world(world, world.offering_cs)
    own = Grade.objects.create(enrolment=_own_enrolment(world), assessment_type=AssessmentType.FINAL,
                               assessment_id=w.offering.pk, score=Decimal("60"), graded_by=world.instructor_cs,
                               approved_by=world.hod_cs, status=GradeStatus.PUBLISHED)
    c = client_for(student_coordinator)
    res = c.post(f"{API}/assessment/grade-requests/", {"grade_id": str(own.pk), "kind": "APPEAL",
                                                       "reason": "my own appeal"})
    assert res.status_code == 201, res.content  # appeals stay open to the student
    listing = c.get(f"{API}/assessment/grade-requests/").json()["results"]
    assert [r["reason"] for r in listing] == ["my own appeal"]
    assert GradeChangeRequest.objects.count() == 2
    assert c.get(f"{API}/delivery/offerings/{w.offering.pk}/announcements/").status_code == 200
    assert c.get(f"{API}/delivery/offerings/{w.offering.pk}/forum/").status_code == 200
    assert c.get(f"{API}/delivery/modules/{w.module.pk}/items/").status_code == 200
    mine = c.post(f"{API}/delivery/offerings/{w.offering.pk}/forum/", {"body_sanitised": "hello"})
    assert mine.status_code == 201, mine.content
    assert c.delete(f"{API}/delivery/forum/{mine.json()['id']}/").status_code == 204  # author window


def test_student_coordinator_keeps_staff_permissions_on_other_offering_in_department(world, client_for,
                                                                                       student_coordinator):
    from apps.assessment.models import GradeChangeRequest
    from apps.delivery.models import ForumPost

    w = _course_world(world, _second_cs_offering(world))
    off = w.offering.pk
    c = client_for(student_coordinator)

    assert b"private circumstances" in c.get(f"{API}/assessment/grade-requests/").content
    res = c.post(f"{API}/assessment/grade-requests/", {"grade_id": str(w.grade.pk), "kind": "CORRECTION",
                                                       "reason": "marking error", "proposed_score": "60"})
    assert res.status_code == 201, res.content
    assert GradeChangeRequest.objects.filter(kind="CORRECTION", grade=w.grade).exists()

    att = c.get(f"{API}/delivery/offerings/{off}/attendance/")
    assert str(world.student_other.pk) in {r["user_id"] for r in att.json()["results"]}
    res = c.post(f"{API}/delivery/offerings/{off}/attendance/", {
        "session_date": str(w.today), "records": [{"user_id": str(world.student_other.pk), "status": "PRESENT"}]})
    assert res.status_code == 200, res.content

    assert b"SECRET-SOLUTIONS" in c.get(f"{API}/delivery/offerings/{off}/modules/").content
    assert c.get(f"{API}/delivery/modules/{w.secret.pk}/items/").status_code == 200
    assert c.post(f"{API}/delivery/offerings/{off}/modules/", {"title": "x", "order_index": 1}).status_code == 201
    assert c.patch(f"{API}/delivery/modules/{w.module.pk}/", {"title": "Week one"}).status_code == 200
    assert c.post(f"{API}/delivery/modules/{w.module.pk}/items/", {"type": "PAGE", "title": "x"}).status_code == 201
    assert c.patch(f"{API}/delivery/items/{w.item.pk}/", {"title": "Notes v2"}).status_code == 200
    assert c.post(f"{API}/delivery/offerings/{off}/announcements/", {"body_sanitised": "hi"}).status_code == 201
    assert c.patch(f"{API}/delivery/announcements/{w.announcement.pk}/",
                   {"body_sanitised": "Exam moved again"}).status_code == 200
    assert c.delete(f"{API}/delivery/forum/{w.post.pk}/").status_code == 204
    assert not ForumPost.objects.filter(pk=w.post.pk).exists()
