"""Postgres guard on issued_transcripts (D36): a signed record may only ever be revoked.

Only ``revoked_at`` NULL -> timestamp (and ``updated_at``) may change; every other column is immutable, a
revocation cannot be undone, and DELETE is forbidden. Applies to every role, including the migration owner.
No-op on SQLite (the ORM-level tests cover behaviour there).
"""

from django.db import migrations

FORWARD_SQL = r"""
CREATE FUNCTION issued_transcripts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'issued_transcripts: rows cannot be deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.student_id IS DISTINCT FROM OLD.student_id
       OR NEW.payload IS DISTINCT FROM OLD.payload
       OR NEW.sha256 IS DISTINCT FROM OLD.sha256
       OR NEW.signature IS DISTINCT FROM OLD.signature
       OR NEW.kid IS DISTINCT FROM OLD.kid
       OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'issued_transcripts: immutable column changed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'issued_transcripts: a revocation cannot be changed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER issued_transcripts_guard_update BEFORE UPDATE ON issued_transcripts
    FOR EACH ROW EXECUTE FUNCTION issued_transcripts_guard();
CREATE TRIGGER issued_transcripts_guard_delete BEFORE DELETE ON issued_transcripts
    FOR EACH ROW EXECUTE FUNCTION issued_transcripts_guard();
"""

REVERSE_SQL = r"""
DROP TRIGGER IF EXISTS issued_transcripts_guard_delete ON issued_transcripts;
DROP TRIGGER IF EXISTS issued_transcripts_guard_update ON issued_transcripts;
DROP FUNCTION IF EXISTS issued_transcripts_guard();
"""


def _run(sql):
    def runner(apps, schema_editor):
        if schema_editor.connection.vendor == "postgresql":
            schema_editor.execute(sql, params=None)

    return runner


class Migration(migrations.Migration):

    dependencies = [("records", "0001_issued_transcripts")]

    operations = [migrations.RunPython(_run(FORWARD_SQL), _run(REVERSE_SQL))]
