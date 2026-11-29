"""PostgreSQL-only controls: RLS policies and insert-only triggers. Skipped on SQLite.

The RLS tests switch to the unprivileged role lms_app (created by
deploy/postgres/init/01-roles.sh) inside the test transaction, exactly like the
production app connection, and set the GUC like DatabaseUserContextMiddleware does.
"""

from decimal import Decimal

import pytest
from django.db import connection, transaction
from django.db.utils import DatabaseError

from apps.academics.models import Enrolment
from apps.assessment.models import AssessmentType, Assignment, Grade, GradeHistory, Submission
from apps.audit.models import AuditLog
from apps.audit.services import record
from apps.delivery.models import Message

RLS_TABLES = ["submissions", "assignments", "messages", "quiz_attempts", "quizzes", "user_roles", "users",
              "role_permissions", "permissions", "course_offerings", "courses", "departments"]


def _require_lms_app():
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = 'lms_app'")
        if cursor.fetchone() is None:
            pytest.skip("role lms_app not present (run the docker compose stack)")


def _as_app_user(user_id):
    """Become lms_app for the rest of the transaction with app.current_user_id = user_id."""
    with connection.cursor() as cursor:
        cursor.execute(f"GRANT SELECT, INSERT, UPDATE ON {', '.join(RLS_TABLES)} TO lms_app")
        cursor.execute("SET LOCAL ROLE lms_app")
        cursor.execute("SELECT set_config('app.current_user_id', %s, true)", [str(user_id) if user_id else ""])


def _visible(table):
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT count(*) FROM {table}")
        return cursor.fetchone()[0]


@pytest.fixture
def rls_world(world, postgres_only):
    _require_lms_app()
    from django.utils import timezone

    a_cs = Assignment.objects.create(offering=world.offering_cs, title="A", instructions="i",
                                     due_at=timezone.now(), max_score=10)
    a_math = Assignment.objects.create(offering=world.offering_math, title="B", instructions="i",
                                       due_at=timezone.now(), max_score=10)
    Submission.objects.create(assignment=a_cs, student=world.student, answer_html_sanitised="<p>mine cs</p>")
    Submission.objects.create(assignment=a_math, student=world.student, answer_html_sanitised="<p>mine m</p>")
    Submission.objects.create(assignment=a_math, student=world.student_other, answer_html_sanitised="<p>o</p>")
    Message.objects.create(author=world.student, recipient=world.instructor_cs, body_sanitised="hello")
    Message.objects.create(author=world.student_other, recipient=world.instructor_math, body_sanitised="private")
    return world


@pytest.mark.parametrize("who, expected_submissions, expected_messages", [
    ("student", 2, 1),  # own submissions; own sent message
    ("student_other", 1, 1),
    ("instructor_cs", 1, 1),  # course staff of CS only; received message
    ("instructor_math", 2, 1),
    ("hod_cs", 1, 0),  # DEPARTMENT scope reaches CS submissions; no messages
    ("sysadmin", 0, 0),  # no submission.view: admins cannot read coursework
])
def test_rls_submissions_and_messages(rls_world, who, expected_submissions, expected_messages):
    with transaction.atomic():
        _as_app_user(getattr(rls_world, who).pk)
        assert _visible("submissions") == expected_submissions
        assert _visible("messages") == expected_messages


def test_rls_fails_closed_without_user(rls_world):
    with transaction.atomic():
        _as_app_user(None)
        assert _visible("submissions") == 0
        assert _visible("messages") == 0


def test_rls_blocks_forged_insert(rls_world):
    with transaction.atomic():
        _as_app_user(rls_world.student.pk)
        with pytest.raises(DatabaseError), transaction.atomic():
            with connection.cursor() as cursor:  # pretend to be someone else
                cursor.execute(
                    "INSERT INTO messages (id, created_at, updated_at, author_id, recipient_id, body_sanitised) "
                    "VALUES (gen_random_uuid(), now(), now(), %s, %s, 'forged')",
                    [str(rls_world.student_other.pk), str(rls_world.instructor_cs.pk)],
                )


@pytest.mark.urls("apps.core.tests.urls")
def test_middleware_sets_and_clears_rls_guc(world, postgres_only, client_for):
    response = client_for(world.student).get("/probe/guc/")
    assert response.json()["guc"] == str(world.student.pk)
    with connection.cursor() as cursor:  # after the request the shared connection is clean
        cursor.execute("SELECT current_setting('app.current_user_id', true)")
        assert cursor.fetchone()[0] in ("", None)


def test_insert_only_triggers(world, postgres_only):
    record("pg.trigger", actor=world.registrar)
    with pytest.raises(DatabaseError), transaction.atomic():
        AuditLog.objects.filter(action="pg.trigger").update(action="forged")
    with pytest.raises(DatabaseError), transaction.atomic():
        AuditLog.objects.filter(action="pg.trigger")._raw_delete(connection.alias)
    grade = Grade.objects.create(
        enrolment=Enrolment.objects.get(user=world.student, offering=world.offering_cs),
        assessment_type=AssessmentType.FINAL, assessment_id=world.offering_cs.pk, score=Decimal("1"),
        graded_by=world.instructor_cs,
    )
    GradeHistory.objects.create(grade=grade, new_score=1, changed_by=world.instructor_cs, reason="initial")
    with pytest.raises(DatabaseError), transaction.atomic():
        GradeHistory.objects.filter(grade=grade).update(reason="rewritten")


@pytest.mark.parametrize("enrolment_status, on_x_expected", [("ACTIVE", False), ("WITHDRAWN", True)])
def test_rls_helper_active_student_holds_no_staff_permission(world, postgres_only, enrolment_status, on_x_expected):
    """SPEC D25: a university-scope staff grant is void on offerings where the user is an ACTIVE student."""
    from apps.rbac.models import Role, ScopeType, UserRole

    user = world.student_other  # ACTIVE STUDENT enrolment in offering_math only
    UserRole.objects.create(user=user, role=Role.objects.get(code="INSTRUCTOR"),
                            scope_type=ScopeType.UNIVERSITY, granted_by=world.registrar)
    Enrolment.objects.filter(user=user, offering=world.offering_math).update(status=enrolment_status)

    def has(offering):
        with connection.cursor() as cursor:
            cursor.execute("SELECT set_config('app.current_user_id', %s, true)", [str(user.pk)])
            cursor.execute("SELECT app_has_offering_permission(%s, 'submission.view')", [str(offering.pk)])
            return cursor.fetchone()[0]

    assert has(world.offering_math) is on_x_expected
    assert has(world.offering_cs) is True  # not enrolled there: grant applies
