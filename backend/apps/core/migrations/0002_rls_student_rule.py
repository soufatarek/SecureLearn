"""Postgres-only: apply SPEC rule D25 inside app_has_offering_permission.

An ACTIVE STUDENT enrolment in an offering holds no staff permission on that offering,
whatever grant/scope (mirrors rbac.services). Staff permission = any code the STUDENT role
does not hold; codes ending _own/_enrolled are never staff permissions.

CREATE OR REPLACE keeps the existing owner, REVOKE and GRANT EXECUTE settings from 0001.
"""

from django.db import migrations

_HEAD = r"""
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
"""

_TAIL = r"""    )
$$;
"""

_STUDENT_RULE = r"""          AND NOT (
              EXISTS (SELECT 1 FROM enrolments e
                      WHERE e.user_id = app_current_user_id() AND e.offering_id = p_offering
                        AND e.status = 'ACTIVE' AND e.role_in_course = 'STUDENT')
              AND p_perm NOT LIKE '%\_own' AND p_perm NOT LIKE '%\_enrolled'
              AND p_perm NOT IN (SELECT p2.code FROM role_permissions rp2
                                 JOIN roles r2 ON r2.id = rp2.role_id
                                 JOIN permissions p2 ON p2.id = rp2.permission_id
                                 WHERE r2.code = 'STUDENT')
          )
"""

FORWARD_SQL = _HEAD + _STUDENT_RULE + _TAIL
REVERSE_SQL = _HEAD + _TAIL  # exactly the 0001 body


def _run(sql):
    def runner(apps, schema_editor):
        if schema_editor.connection.vendor == "postgresql":
            schema_editor.execute(sql, params=None)  # None: no %-placeholder parsing

    return runner


class Migration(migrations.Migration):
    dependencies = [("core", "0001_postgres_security")]
    operations = [migrations.RunPython(_run(FORWARD_SQL), _run(REVERSE_SQL))]
