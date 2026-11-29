"""Postgres-only database security controls (no-op on SQLite):

1. app_current_user_id(): reads the per-request GUC app.current_user_id (set by
   DatabaseUserContextMiddleware / apps.core.db.rls_user).
2. app_has_offering_permission(offering, perm): SECURITY DEFINER helper mirroring
   rbac.services scope rules (UNIVERSITY/FACULTY/DEPARTMENT/COURSE, active grants,
   ACTIVE user) so policies can recognise course staff.
3. Row-level security on submissions, quiz_attempts, messages. RLS applies to lms_app
   (not to the table owner lms_migrate, which runs migrations and admin commands).
   No DELETE policy exists, so lms_app can never delete these rows.
4. Insert-only triggers on audit_logs and grade_history.
5. Privileges: if role lms_app exists it loses UPDATE/DELETE/TRUNCATE on the insert-only
   tables; if lms_audit exists it may read audit_logs.
"""

from django.db import migrations

FORWARD_SQL = r"""
CREATE OR REPLACE FUNCTION app_current_user_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_user_id', true), '')::uuid
$$;

CREATE OR REPLACE FUNCTION app_has_offering_permission(p_offering uuid, p_perm text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1
        FROM user_roles ur
        JOIN users u ON u.id = ur.user_id AND u.status = 'ACTIVE'
        JOIN role_permissions rp ON rp.role_id = ur.role_id
        JOIN permissions p ON p.id = rp.permission_id AND p.code = p_perm
        JOIN course_offerings o ON o.id = p_offering
        JOIN courses c ON c.id = o.course_id
        JOIN departments d ON d.id = c.department_id
        WHERE ur.user_id = app_current_user_id()
          AND ur.valid_from <= statement_timestamp()
          AND (ur.valid_to IS NULL OR ur.valid_to > statement_timestamp())
          AND (ur.scope_type = 'UNIVERSITY'
               OR (ur.scope_type = 'FACULTY' AND ur.scope_id = d.faculty_id)
               OR (ur.scope_type = 'DEPARTMENT' AND ur.scope_id = d.id)
               OR (ur.scope_type = 'COURSE' AND ur.scope_id = o.id))
    )
$$;
REVOKE ALL ON FUNCTION app_has_offering_permission(uuid, text) FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lms_app') THEN
        GRANT EXECUTE ON FUNCTION app_has_offering_permission(uuid, text) TO lms_app;
    END IF;
END $$;

-- submissions: owner and course staff
ALTER TABLE submissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY submissions_select ON submissions FOR SELECT USING (
    student_id = app_current_user_id()
    OR app_has_offering_permission(
        (SELECT a.offering_id FROM assignments a WHERE a.id = assignment_id), 'submission.view'));
CREATE POLICY submissions_insert ON submissions FOR INSERT
    WITH CHECK (student_id = app_current_user_id());
CREATE POLICY submissions_update ON submissions FOR UPDATE
    USING (student_id = app_current_user_id()
           OR app_has_offering_permission(
               (SELECT a.offering_id FROM assignments a WHERE a.id = assignment_id), 'submission.view'))
    WITH CHECK (student_id = app_current_user_id()
           OR app_has_offering_permission(
               (SELECT a.offering_id FROM assignments a WHERE a.id = assignment_id), 'submission.view'));

-- quiz_attempts: owner and course staff
ALTER TABLE quiz_attempts ENABLE ROW LEVEL SECURITY;
CREATE POLICY quiz_attempts_select ON quiz_attempts FOR SELECT USING (
    student_id = app_current_user_id()
    OR app_has_offering_permission(
        (SELECT q.offering_id FROM quizzes q WHERE q.id = quiz_id), 'quiz_attempt.view'));
CREATE POLICY quiz_attempts_insert ON quiz_attempts FOR INSERT
    WITH CHECK (student_id = app_current_user_id());
CREATE POLICY quiz_attempts_update ON quiz_attempts FOR UPDATE
    USING (student_id = app_current_user_id()
           OR app_has_offering_permission(
               (SELECT q.offering_id FROM quizzes q WHERE q.id = quiz_id), 'quiz_attempt.grade'))
    WITH CHECK (student_id = app_current_user_id()
           OR app_has_offering_permission(
               (SELECT q.offering_id FROM quizzes q WHERE q.id = quiz_id), 'quiz_attempt.grade'));

-- messages: sender and recipient only
ALTER TABLE messages ENABLE ROW LEVEL SECURITY;
CREATE POLICY messages_select ON messages FOR SELECT USING (
    author_id = app_current_user_id() OR recipient_id = app_current_user_id());
CREATE POLICY messages_insert ON messages FOR INSERT
    WITH CHECK (author_id = app_current_user_id());

-- insert-only tables
CREATE OR REPLACE FUNCTION app_forbid_modification() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% on % is not allowed: table is insert-only', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER audit_logs_insert_only BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION app_forbid_modification();
CREATE TRIGGER grade_history_insert_only BEFORE UPDATE OR DELETE ON grade_history
    FOR EACH ROW EXECUTE FUNCTION app_forbid_modification();

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lms_app') THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs, grade_history FROM lms_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lms_audit') THEN
        GRANT SELECT ON audit_logs TO lms_audit;
    END IF;
END $$;
"""

REVERSE_SQL = r"""
DROP TRIGGER IF EXISTS grade_history_insert_only ON grade_history;
DROP TRIGGER IF EXISTS audit_logs_insert_only ON audit_logs;
DROP FUNCTION IF EXISTS app_forbid_modification();
DROP POLICY IF EXISTS messages_insert ON messages;
DROP POLICY IF EXISTS messages_select ON messages;
ALTER TABLE messages DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS quiz_attempts_update ON quiz_attempts;
DROP POLICY IF EXISTS quiz_attempts_insert ON quiz_attempts;
DROP POLICY IF EXISTS quiz_attempts_select ON quiz_attempts;
ALTER TABLE quiz_attempts DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS submissions_update ON submissions;
DROP POLICY IF EXISTS submissions_insert ON submissions;
DROP POLICY IF EXISTS submissions_select ON submissions;
ALTER TABLE submissions DISABLE ROW LEVEL SECURITY;
DROP FUNCTION IF EXISTS app_has_offering_permission(uuid, text);
DROP FUNCTION IF EXISTS app_current_user_id();
"""


def _run(sql):
    def runner(apps, schema_editor):
        if schema_editor.connection.vendor == "postgresql":
            schema_editor.execute(sql, params=None)  # None: no %-placeholder parsing

    return runner


class Migration(migrations.Migration):
    dependencies = [
        ("accounts", "0001_initial"),
        ("rbac", "0002_seed_catalogue"),
        ("academics", "0001_initial"),
        ("delivery", "0001_initial"),
        ("assessment", "0001_initial"),
        ("audit", "0001_initial"),
    ]
    operations = [migrations.RunPython(_run(FORWARD_SQL), _run(REVERSE_SQL))]
