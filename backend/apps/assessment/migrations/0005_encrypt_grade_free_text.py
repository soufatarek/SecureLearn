"""Encrypt grade free text at rest (SRS M07-02, D43).

grade_history.reason, grade_change_requests.reason and grade_change_requests.decision_note become BYTEA
``*_enc`` columns (AES-256-GCM, AAD ``<table>.<column>|<pk>``). Reversible: the reverse decrypts back into the
plaintext columns. One atomic migration, so no other session ever sees ``grade_history_insert_only`` disabled.
Plaintext is never logged. Needs the field-encryption key set (FIELD_ENCRYPTION_KEYS) in the environment.
"""

from django.db import migrations, models

import apps.core.fields
from apps.core import crypto

BATCH = 500
TRIGGER_TABLE = "grade_history"
TRIGGER = "grade_history_insert_only"

# (model, plaintext column, ciphertext attname, final table, final column)
COLUMNS = [
    ("GradeHistory", "reason", "reason_ciphertext", "grade_history", "reason_enc"),
    ("GradeChangeRequest", "reason", "reason_ciphertext", "grade_change_requests", "reason_enc"),
    ("GradeChangeRequest", "decision_note", "decision_note_ciphertext", "grade_change_requests",
     "decision_note_enc"),
]


def _set_trigger(schema_editor, enabled: bool) -> None:
    if schema_editor.connection.vendor != "postgresql":
        return
    if not enabled:
        # Fire any deferred FK checks now: PostgreSQL refuses ALTER TABLE while trigger events are pending.
        schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")
    action = "ENABLE" if enabled else "DISABLE"
    schema_editor.execute(f"ALTER TABLE {TRIGGER_TABLE} {action} TRIGGER {TRIGGER}")


def _flush_deferred(schema_editor) -> None:
    if schema_editor.connection.vendor == "postgresql":
        schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")


def _batches(manager, columns):
    last_pk = None
    while True:
        qs = manager.order_by("pk")
        if last_pk is not None:
            qs = qs.filter(pk__gt=last_pk)
        rows = list(qs.values_list("pk", *columns)[:BATCH])
        if not rows:
            return
        last_pk = rows[-1][0]
        yield rows


def encrypt_forward(apps, schema_editor):
    _set_trigger(schema_editor, enabled=False)
    for model_name, plain, cipher, table, column in COLUMNS:
        manager = apps.get_model("assessment", model_name)._base_manager
        for rows in _batches(manager, [plain]):
            for pk, text in rows:
                if text is None or text == "":
                    continue  # stays NULL
                blob = crypto.encrypt(text, f"{table}.{column}|{pk}".encode())
                manager.filter(pk=pk).update(**{cipher: blob})
    _flush_deferred(schema_editor)
    _set_trigger(schema_editor, enabled=True)


def decrypt_reverse(apps, schema_editor):
    _set_trigger(schema_editor, enabled=False)
    for model_name, plain, cipher, table, column in COLUMNS:
        manager = apps.get_model("assessment", model_name)._base_manager
        for rows in _batches(manager, [cipher]):
            for pk, blob in rows:
                text = "" if blob is None else crypto.decrypt(bytes(blob), f"{table}.{column}|{pk}".encode())
                manager.filter(pk=pk).update(**{plain: text})
    _flush_deferred(schema_editor)
    _set_trigger(schema_editor, enabled=True)


def set_lock_timeout(apps, schema_editor):
    """Fail fast instead of queueing behind a long transaction while holding ACCESS EXCLUSIVE locks."""
    if schema_editor.connection.vendor == "postgresql":
        schema_editor.execute("SET LOCAL lock_timeout = '5s'")


def rewrite_tables(apps, schema_editor):
    """DROP COLUMN only hides the plaintext: CLUSTER rewrites both tables so it is physically gone from the live
    database (earlier WAL and base backups keep it until they expire, D43)."""
    if schema_editor.connection.vendor != "postgresql":
        return
    schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")  # CLUSTER refuses tables with pending trigger events
    for table in ("grade_history", "grade_change_requests"):
        schema_editor.execute(f"CLUSTER {table} USING {table}_pkey")


def _enc(column):
    return apps.core.fields.EncryptedTextField(db_column=column)


class Migration(migrations.Migration):

    dependencies = [
        ("assessment", "0004_grade_version"),
        # the insert-only trigger is created by core 0001; it must exist before this migration disables it
        ("core", "0001_postgres_security"),
    ]

    operations = [
        migrations.RunPython(set_lock_timeout, migrations.RunPython.noop),
        migrations.RemoveConstraint(model_name="gradehistory", name="grade_history_reason_required"),
        migrations.RemoveConstraint(model_name="gradechangerequest", name="grade_requests_reason_required"),
        migrations.AddField(model_name="gradehistory", name="reason_ciphertext", field=_enc("reason_enc")),
        migrations.AddField(model_name="gradechangerequest", name="reason_ciphertext", field=_enc("reason_enc")),
        migrations.AddField(model_name="gradechangerequest", name="decision_note_ciphertext",
                            field=_enc("decision_note_enc")),
        migrations.RunPython(encrypt_forward, decrypt_reverse),
        migrations.AlterField(model_name="gradehistory", name="reason",
                              field=models.TextField(null=True, blank=True, default="")),
        migrations.AlterField(model_name="gradechangerequest", name="reason",
                              field=models.TextField(null=True, blank=True, default="")),
        migrations.AlterField(model_name="gradechangerequest", name="decision_note",
                              field=models.TextField(null=True, blank=True, default="")),
        migrations.RemoveField(model_name="gradehistory", name="reason"),
        migrations.RemoveField(model_name="gradechangerequest", name="reason"),
        migrations.RemoveField(model_name="gradechangerequest", name="decision_note"),
        migrations.RunPython(rewrite_tables, migrations.RunPython.noop),
        migrations.RenameField(model_name="gradehistory", old_name="reason_ciphertext", new_name="reason"),
        migrations.RenameField(model_name="gradechangerequest", old_name="reason_ciphertext", new_name="reason"),
        migrations.RenameField(model_name="gradechangerequest", old_name="decision_note_ciphertext",
                               new_name="decision_note"),
        migrations.AddConstraint(
            model_name="gradehistory",
            constraint=models.CheckConstraint(condition=models.Q(reason__isnull=False),
                                              name="grade_history_reason_required")),
        migrations.AddConstraint(
            model_name="gradechangerequest",
            constraint=models.CheckConstraint(condition=models.Q(reason__isnull=False),
                                              name="grade_requests_reason_required")),
    ]
