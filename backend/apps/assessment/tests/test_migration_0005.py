"""Migration 0005 encrypts grade free text forwards and restores plaintext backwards (M07-02, D43)."""

import uuid
from unittest import mock

import pytest
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from apps.assessment.tests.grade_text_helpers import make_grade, raw_value
from apps.core import crypto

pytestmark = pytest.mark.django_db(transaction=True, serialized_rollback=True)

OLD = [("assessment", "0004_grade_version")]
NEW = [("assessment", "0005_encrypt_grade_free_text")]


def migrate(targets):
    executor = MigrationExecutor(connection)
    executor.migrate(targets)
    return executor.loader.project_state(targets).apps


def columns(table):
    with connection.cursor() as cursor:
        return {c.name for c in connection.introspection.get_table_description(cursor, table)}


def trigger_enabled():
    if connection.vendor != "postgresql":
        return None
    with connection.cursor() as cursor:
        cursor.execute("SELECT tgenabled FROM pg_trigger WHERE tgname = 'grade_history_insert_only'")
        return cursor.fetchone()[0]


def filenodes():
    if connection.vendor != "postgresql":
        return None
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_relation_filenode('grade_history'), "
                       "pg_relation_filenode('grade_change_requests')")
        return cursor.fetchone()


def test_forward_encrypts_and_reverse_restores(world):
    grade = make_grade(world)
    try:
        old = migrate(OLD)
        History, Request = old.get_model("assessment", "GradeHistory"), old.get_model("assessment", "GradeChangeRequest")
        h = History.objects.create(id=uuid.uuid4(), grade_id=grade.pk, new_score=1, changed_by_id=world.hod_cs.pk,
                                   reason="plain history reason", changed_at=timezone.now())
        r1 = Request.objects.create(id=uuid.uuid4(), grade_id=grade.pk, kind="APPEAL",
                                    requested_by_id=world.student.pk, reason="plain request reason",
                                    decision_note="plain note")
        r2 = Request.objects.create(id=uuid.uuid4(), grade_id=grade.pk, kind="CORRECTION", proposed_score=3,
                                    requested_by_id=world.instructor_cs.pk, reason="no note here")

        before = filenodes()
        new = migrate(NEW)
        if before is not None:  # CLUSTER rewrote both tables: the dropped plaintext is physically gone
            after = filenodes()
            assert after[0] != before[0] and after[1] != before[1]
        assert trigger_enabled() in (None, "O")
        assert {"reason_enc"} <= columns("grade_history") and "reason" not in columns("grade_history")
        assert {"reason_enc", "decision_note_enc"} <= columns("grade_change_requests")
        assert not {"reason", "decision_note"} & columns("grade_change_requests")
        for table, column, pk, plain in [("grade_history", "reason_enc", h.pk, "plain history reason"),
                                         ("grade_change_requests", "reason_enc", r1.pk, "plain request reason"),
                                         ("grade_change_requests", "decision_note_enc", r1.pk, "plain note")]:
            raw = raw_value(table, column, pk)
            assert plain.encode() not in raw
            assert crypto.decrypt(raw, f"{table}.{column}|{pk}".encode()) == plain
        # the historical model's own field decrypts too (AAD uses the final table and column names)
        NewHistory, NewRequest = new.get_model("assessment", "GradeHistory"), new.get_model(
            "assessment", "GradeChangeRequest")
        assert NewHistory.objects.get(pk=h.pk).reason == "plain history reason"
        assert NewRequest.objects.get(pk=r1.pk).reason == "plain request reason"
        assert NewRequest.objects.get(pk=r1.pk).decision_note == "plain note"
        assert raw_value("grade_change_requests", "decision_note_enc", r2.pk) is None
        assert (new.get_model("assessment", "GradeChangeRequest").objects.get(pk=r2.pk).decision_note is None)

        old = migrate(OLD)
        assert trigger_enabled() in (None, "O")
        assert {"reason"} <= columns("grade_history") and "reason_enc" not in columns("grade_history")
        assert old.get_model("assessment", "GradeHistory").objects.get(pk=h.pk).reason == "plain history reason"
        Request = old.get_model("assessment", "GradeChangeRequest")
        assert Request.objects.get(pk=r1.pk).decision_note == "plain note"
        assert Request.objects.get(pk=r2.pk).reason == "no note here"
        assert Request.objects.get(pk=r2.pk).decision_note == ""
    finally:
        migrate(NEW)


def test_failed_migration_rolls_back_completely(world):
    grade = make_grade(world)
    try:
        old = migrate(OLD)
        History = old.get_model("assessment", "GradeHistory")
        ids = [History.objects.create(id=uuid.uuid4(), grade_id=grade.pk, new_score=1,
                                      changed_by_id=world.hod_cs.pk, reason=f"plain reason {n}",
                                      changed_at=timezone.now()).pk for n in range(2)]
        real = crypto.encrypt
        calls = {"n": 0}

        def flaky(text, aad):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("boom")
            return real(text, aad)

        with mock.patch.object(crypto, "encrypt", flaky):
            with pytest.raises(RuntimeError, match="boom"):
                migrate(NEW)
        assert "reason" in columns("grade_history") and "reason_enc" not in columns("grade_history")
        assert not {"reason_enc", "decision_note_enc"} & columns("grade_change_requests")
        assert {"reason", "decision_note"} <= columns("grade_change_requests")
        history = migrate(OLD).get_model("assessment", "GradeHistory")
        assert sorted(history.objects.filter(pk__in=ids).values_list("reason", flat=True)) == [
            "plain reason 0", "plain reason 1"]
        assert trigger_enabled() in (None, "O")
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM django_migrations WHERE app = 'assessment' AND name = %s",
                           ["0005_encrypt_grade_free_text"])
            assert cursor.fetchone()[0] == 0
    finally:
        migrate(NEW)
