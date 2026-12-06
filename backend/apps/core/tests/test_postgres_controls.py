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
from apps.assessment.models import AssessmentType, Assignment, Grade, GradeHistory, Submission, SubmissionFile
from apps.audit.models import AuditLog
from apps.audit.services import record
from apps.delivery.models import Message

RLS_TABLES = ["submissions", "submission_files", "assignments", "messages", "quiz_attempts", "quizzes", "user_roles", "users",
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


@pytest.mark.urls("apps.core.tests.urls")
def test_middleware_resets_a_stale_rls_guc_for_anonymous_requests(world, postgres_only, api_client, client_for):
    """Persistent connections (CONN_MAX_AGE): a value left on the connection by an earlier request must not reach
    an anonymous request's view, and an authenticated request sees only its own user."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT set_config('app.current_user_id', %s, false)", [str(world.student_other.pk)])
    assert api_client.get("/probe/guc-anon/").json()["guc"] in ("", None)
    with connection.cursor() as cursor:
        cursor.execute("SELECT set_config('app.current_user_id', %s, false)", [str(world.student_other.pk)])
    assert client_for(world.student).get("/probe/guc/").json()["guc"] == str(world.student.pk)
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('app.current_user_id', true)")
        assert cursor.fetchone()[0] in ("", None)


def _session_guc():
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('app.current_user_id', true)")
        return cursor.fetchone()[0]


@pytest.fixture
def pg_autocommit(request, transactional_db):
    """Real autocommit semantics (transaction=True): one connection reused across requests, like CONN_MAX_AGE > 0.

    serialized_rollback (on the marks) restores the migration-seeded rows each flush removes; sync_rbac is belt and braces.
    """
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL-only control (run via docker compose)")
    from django.core.management import call_command

    call_command("sync_rbac")
    return request.getfixturevalue("world")


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
@pytest.mark.urls("apps.core.tests.urls")
def test_view_exception_does_not_leave_rls_guc(pg_autocommit, client_for, api_client):
    world = pg_autocommit
    client = client_for(world.student)
    client.raise_request_exception = False
    assert client.get("/probe/guc-boom/").status_code == 500
    assert _session_guc() in ("", None)
    assert api_client.get("/probe/guc-anon/").json()["guc"] in ("", None)


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
@pytest.mark.urls("apps.core.tests.urls")
def test_swallowed_db_error_in_atomic_request_does_not_leave_rls_guc(pg_autocommit, client_for, api_client):
    world = pg_autocommit
    client = client_for(world.student)
    client.raise_request_exception = False
    client.get("/probe/db-error/")
    assert _session_guc() in ("", None)
    assert api_client.get("/probe/guc-anon/").json()["guc"] in ("", None)


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
@pytest.mark.urls("apps.core.tests.urls")
def test_committed_stale_rls_guc_is_reset_for_anonymous_and_authenticated(pg_autocommit, client_for, api_client):
    from apps.core.db import set_rls_user

    world = pg_autocommit
    set_rls_user(world.student_other.pk)  # autocommit: the value is committed on the session
    assert api_client.get("/probe/guc-anon/").json()["guc"] in ("", None)
    set_rls_user(world.student_other.pk)
    assert client_for(world.student).get("/probe/guc/").json()["guc"] == str(world.student.pk)
    assert _session_guc() in ("", None)


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_rls_user_in_rolled_back_atomic_leaves_guc_empty(pg_autocommit):
    from apps.core.db import rls_user

    world = pg_autocommit
    with pytest.raises(RuntimeError), transaction.atomic():
        with rls_user(world.student.pk):
            raise RuntimeError
    assert _session_guc() in ("", None)


def test_persistent_connections_are_bounded():
    from django.conf import settings

    db = settings.DATABASES["default"]
    if db["ENGINE"] != "django.db.backends.postgresql":
        pytest.skip("PostgreSQL settings only")
    assert 0 <= db["CONN_MAX_AGE"] <= 3600 and db["CONN_HEALTH_CHECKS"] is True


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
        GradeHistory.objects.filter(grade=grade).update(new_score=2)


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


# --------------------------------------------------------------------------- submission_files (WP2)
@pytest.fixture
def rls_files(rls_world):
    from django.utils import timezone

    a_cs = Assignment.objects.get(offering=rls_world.offering_cs)
    a_math = Assignment.objects.get(offering=rls_world.offering_math)

    def make(assignment, student):
        return SubmissionFile.objects.create(
            assignment=assignment, student=student, original_filename="f.pdf", extension="pdf",
            content_type="application/pdf", size_bytes=10, sha256="0" * 64, received_at=timezone.now())

    return {"cs": make(a_cs, rls_world.student), "math": make(a_math, rls_world.student),
            "other": make(a_math, rls_world.student_other)}


@pytest.mark.parametrize("who, expected", [
    ("student", 2), ("student_other", 1), ("instructor_cs", 1), ("instructor_math", 2), ("hod_cs", 1),
    ("sysadmin", 0),
])
def test_rls_submission_files(rls_world, rls_files, who, expected):
    with transaction.atomic():
        _as_app_user(getattr(rls_world, who).pk)
        assert _visible("submission_files") == expected


def test_rls_submission_files_fail_closed_and_owner_only_writes(rls_world, rls_files):
    with transaction.atomic():
        _as_app_user(None)
        assert _visible("submission_files") == 0
    with transaction.atomic():
        _as_app_user(rls_world.instructor_cs.pk)  # staff can read but not update scan fields or delete
        with connection.cursor() as cursor:
            cursor.execute("UPDATE submission_files SET scan_status = 'CLEAN'")
            assert cursor.rowcount == 0
        with pytest.raises(DatabaseError), transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("DELETE FROM submission_files")
    with transaction.atomic():
        _as_app_user(rls_world.student.pk)
        with pytest.raises(DatabaseError), transaction.atomic():  # even the owner cannot rewrite the evidence
            with connection.cursor() as cursor:
                cursor.execute("UPDATE submission_files SET sha256 = repeat('f', 64)")
        with pytest.raises(DatabaseError), transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("UPDATE submission_files SET scan_status = 'BOGUS'")
        with connection.cursor() as cursor:  # RLS: only the student's own rows are reachable by the update at all
            cursor.execute("UPDATE submission_files SET scan_signature = 'x'")
            assert cursor.rowcount == 2
        with pytest.raises(DatabaseError), transaction.atomic():
            with connection.cursor() as cursor:  # no DELETE policy for lms_app at all
                cursor.execute("DELETE FROM submission_files")


def test_rls_pending_refs_and_scan_counts_functions(rls_world, rls_files):
    import datetime

    from django.utils import timezone

    from apps.assessment.tasks import pending_file_refs

    with connection.cursor() as cursor:  # the immutability trigger forbids this: switch triggers off for the statement
        cursor.execute("SET session_replication_role = replica")
        SubmissionFile.objects.update(received_at=timezone.now() - datetime.timedelta(hours=1))
        cursor.execute("SET session_replication_role = DEFAULT")
    with transaction.atomic():
        _as_app_user(None)  # no RLS visibility, yet the SECURITY DEFINER functions see every row
        assert _visible("submission_files") == 0
        assert len(pending_file_refs(300)) == 3
        with connection.cursor() as cursor:
            cursor.execute("SELECT scan_status, n FROM submission_file_scan_counts()")
            assert dict(cursor.fetchall()) == {"PENDING": 3}


def test_submission_files_guard_trigger(rls_world, rls_files):
    """DB-level limits on UPDATE, whatever the caller (here the superuser, so RLS is not what blocks them)."""
    row = SubmissionFile.objects.get(pk=rls_files["cs"].pk)

    def update(sql, params=None):
        with pytest.raises(DatabaseError), transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(f"UPDATE submission_files SET {sql} WHERE id = %s", [*(params or []), str(row.pk)])

    update("sha256 = repeat('e', 64)")
    update("size_bytes = 99")
    update("is_late = true")
    update("extension = 'zip'")
    update("content_type = 'application/zip'")
    update("storage_name = gen_random_uuid()")
    update("received_at = now()")
    update("student_id = %s", [str(rls_world.student_other.pk)])
    update("assignment_id = %s", [str(rls_files["other"].assignment_id)])
    update("original_filename = 'something else'")
    update("scan_status = 'BOGUS'")
    with connection.cursor() as cursor:
        cursor.execute("UPDATE submission_files SET original_filename = 'redacted' WHERE id = %s", [str(row.pk)])
        cursor.execute("UPDATE submission_files SET scan_status = 'CLEAN', scan_attempts = 1 WHERE id = %s", [str(row.pk)])
    update("scan_status = 'PENDING'")  # a decided file never goes back
    update("scan_status = 'INFECTED'")
    row.refresh_from_db()
    assert row.original_filename == "redacted" and row.scan_status == "CLEAN"


def test_rls_submission_files_insert_is_pending_only(rls_world):
    """A row is born unscanned: lms_app (the owner, under RLS) cannot insert a verdict."""
    from django.utils import timezone

    assignment = Assignment.objects.get(offering=rls_world.offering_cs)

    def make(**extra):
        return SubmissionFile.objects.create(
            assignment=assignment, student=rls_world.student, original_filename="f.pdf", extension="pdf",
            content_type="application/pdf", size_bytes=10, sha256="0" * 64, received_at=timezone.now(), **extra)

    with transaction.atomic():
        _as_app_user(rls_world.student.pk)
        for verdict in ({"scan_status": "CLEAN"}, {"scan_status": "INFECTED"}, {"scanned_at": timezone.now()},
                        {"scan_signature": "x"}, {"scan_attempts": 3}):
            with pytest.raises(DatabaseError), transaction.atomic():
                make(**verdict)
        make()  # an unscanned receipt is fine
        assert _visible("submission_files") == 1


def test_erasure_restores_the_callers_rls_user(rls_world, rls_files):
    from apps.core.db import set_rls_user
    from apps.privacy.services import anonymise_user

    def guc():
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('app.current_user_id', true)")
            return cursor.fetchone()[0] or ""

    set_rls_user(rls_world.registrar.pk)
    anonymise_user(rls_world.student)
    assert guc() == str(rls_world.registrar.pk)  # the handler's identity survives the erasure
    assert set(SubmissionFile.objects.filter(student=rls_world.student).values_list("original_filename", flat=True)) == {"redacted"}
    set_rls_user(None)
    anonymise_user(rls_world.student_other)  # the retention task has no RLS user at all
    assert guc() == ""


def test_issued_transcripts_guard_trigger(world, postgres_only):
    """L6: a signed transcript can only be revoked (NULL -> timestamp); nothing else changes, nothing is deleted,
    whatever the role (here the superuser)."""
    from django.utils import timezone

    from apps.records.models import IssuedTranscript

    row = IssuedTranscript.objects.create(student=world.student, payload="{}", sha256="a" * 64, signature="sig",
                                          kid="kid", issued_at=timezone.now())

    def refused(sql, params=None):
        with pytest.raises(DatabaseError), transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(sql, [*(params or []), str(row.pk)])

    refused("UPDATE issued_transcripts SET payload = '{\"x\":1}' WHERE id = %s")
    refused("UPDATE issued_transcripts SET sha256 = repeat('b', 64) WHERE id = %s")
    refused("UPDATE issued_transcripts SET signature = 'other' WHERE id = %s")
    refused("UPDATE issued_transcripts SET kid = 'other' WHERE id = %s")
    refused("UPDATE issued_transcripts SET issued_at = now() WHERE id = %s")
    refused("UPDATE issued_transcripts SET student_id = %s WHERE id = %s", [str(world.student_other.pk)])
    refused("DELETE FROM issued_transcripts WHERE id = %s")
    with connection.cursor() as cursor:
        cursor.execute("UPDATE issued_transcripts SET revoked_at = now() WHERE id = %s", [str(row.pk)])
    refused("UPDATE issued_transcripts SET revoked_at = NULL WHERE id = %s")  # un-revoking is refused
    refused("UPDATE issued_transcripts SET revoked_at = now() + interval '1 day' WHERE id = %s")
    refused("DELETE FROM issued_transcripts WHERE id = %s")
    row.refresh_from_db()
    assert row.revoked_at is not None and row.payload == "{}"
