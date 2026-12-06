"""M07-02 / D43: grade free text is encrypted at rest and bound to its row."""

import uuid
from decimal import Decimal
from unittest import mock

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import override_settings

from apps.assessment.models import GradeChangeRequest, GradeHistory
from apps.assessment.services import grading
from apps.assessment.tests.grade_text_helpers import make_grade, raw_value
from apps.core import crypto

pytestmark = pytest.mark.django_db

REASON = "Question three was marked against the wrong rubric"
NOTE = "Re-marked by the second examiner"


def decided_request(world):
    grade = make_grade(world)
    req = grading.create_change_request(user=world.student, grade=grade, kind="APPEAL", reason=REASON,
                                        proposed_score=None)
    grading.decide_change_request(user=world.hod_cs, request_id=req.pk, decision="APPROVED", note=NOTE,
                                  final_score=Decimal("75"))
    return grade, req


def test_database_holds_only_ciphertext_and_models_return_plaintext(world):
    grade, req = decided_request(world)
    history = GradeHistory.objects.get(grade=grade)
    for table, column, pk, plain in [
        ("grade_change_requests", "reason_enc", req.pk, REASON),
        ("grade_change_requests", "decision_note_enc", req.pk, NOTE),
        ("grade_history", "reason_enc", history.pk, f"{REASON} / {NOTE}"),
    ]:
        raw = raw_value(table, column, pk)
        assert isinstance(raw, bytes) and raw[0] == crypto.VERSION
        assert plain.encode() not in raw and b"Question three" not in raw
    fresh = GradeChangeRequest.objects.get(pk=req.pk)
    assert fresh.reason == REASON and fresh.decision_note == NOTE
    assert GradeHistory.objects.get(pk=history.pk).reason == f"{REASON} / {NOTE}"


def test_ciphertext_is_bound_to_its_row(world):
    grade, req = decided_request(world)
    second = make_grade(world, assessment_id=uuid.uuid4())
    other = grading.create_change_request(user=world.student, grade=second, kind="APPEAL", reason="other",
                                          proposed_score=None)
    blob = raw_value("grade_change_requests", "reason_enc", req.pk)
    with connection.cursor() as cursor:
        cursor.execute("UPDATE grade_change_requests SET reason_enc = %s WHERE id = %s",
                       [blob, str(other.pk) if connection.vendor == "postgresql" else other.pk.hex])
    with pytest.raises(crypto.DecryptionError):
        _ = GradeChangeRequest.objects.get(pk=other.pk).reason


def test_update_with_plaintext_fails_closed(world):
    _, req = decided_request(world)
    with pytest.raises(TypeError):
        GradeChangeRequest.objects.filter(pk=req.pk).update(reason="plain")


# --------------------------------------------------------------------------- key rotation (PostgreSQL only)
def trigger_state():
    with connection.cursor() as cursor:
        cursor.execute("SELECT tgenabled FROM pg_trigger WHERE tgname = 'grade_history_insert_only'")
        return cursor.fetchone()[0]


def test_rotation_reencrypts_insert_only_table_as_owner(world, postgres_only):
    grade = make_grade(world)
    with override_settings(FIELD_ENCRYPTION_ACTIVE_KEY="test0"):
        history = GradeHistory.objects.create(grade=grade, new_score=1, changed_by=world.instructor_cs,
                                              reason="rotate me")
    assert crypto.key_id_of(raw_value("grade_history", "reason_enc", history.pk)) == "test0"
    call_command("rotate_field_keys")
    assert crypto.key_id_of(raw_value("grade_history", "reason_enc", history.pk)) == "test1"
    assert GradeHistory.objects.get(pk=history.pk).reason == "rotate me"
    assert trigger_state() == "O"


def test_rotation_refuses_insert_only_table_when_not_owner(world, postgres_only):
    grade = make_grade(world)
    with override_settings(FIELD_ENCRYPTION_ACTIVE_KEY="test0"):
        history = GradeHistory.objects.create(grade=grade, new_score=1, changed_by=world.instructor_cs,
                                              reason="rotate me")
    before = raw_value("grade_history", "reason_enc", history.pk)
    with mock.patch("apps.core.management.commands.rotate_field_keys._owns_table", return_value=False):
        with pytest.raises(CommandError, match="migrate"):
            call_command("rotate_field_keys")
    assert raw_value("grade_history", "reason_enc", history.pk) == before
    assert trigger_state() == "O"
