import pytest
from django.db import connection, transaction

from apps.audit.models import AuditLog, Outcome
from apps.audit.services import GENESIS_HASH, record, verify_chain

pytestmark = pytest.mark.django_db


def test_chain_links_and_verifies(world):
    start = AuditLog.objects.count()  # world fixture already audited its role grants
    record("test.one", actor=world.registrar, object_type="grade", object_id="g1")
    record("test.two", actor=world.auditor, outcome=Outcome.DENIED)
    rows = list(AuditLog.objects.order_by("id"))
    assert len(rows) == start + 2
    assert rows[0].prev_hash == GENESIS_HASH
    assert rows[-1].prev_hash == rows[-2].hash
    ok, bad, checked = verify_chain()
    assert ok and bad is None and checked == len(rows)


def test_tampering_is_detected(world):
    record("test.a", actor=world.registrar)
    record("test.b", actor=world.registrar)
    victim = AuditLog.objects.order_by("id").first()
    with connection.cursor() as cursor:
        if connection.vendor == "postgresql":  # simulate a DBA bypassing the trigger (superuser only)
            cursor.execute("SET LOCAL session_replication_role = 'replica'")
        cursor.execute("UPDATE audit_logs SET outcome = 'DENIED' WHERE id = %s", [victim.id])
        if connection.vendor == "postgresql":
            cursor.execute("SET LOCAL session_replication_role = 'origin'")
    ok, bad, _ = verify_chain()
    assert not ok and bad == victim.id


def test_orm_refuses_update_and_delete(world):
    record("test.c", actor=world.registrar)
    entry = AuditLog.objects.latest("id")
    entry.action = "forged"
    with pytest.raises(PermissionError):
        entry.save()
    with pytest.raises(PermissionError):
        entry.delete()


def test_success_is_atomic_with_the_change(world):
    class Boom(Exception):
        pass

    with pytest.raises(Boom), transaction.atomic():
        record("test.rolled_back", actor=world.registrar)
        raise Boom
    assert not AuditLog.objects.filter(action="test.rolled_back").exists()
    ok, _, _ = verify_chain()
    assert ok


def test_denied_written_immediately(world):
    with transaction.atomic():
        record("test.denied", actor=world.student, outcome=Outcome.DENIED)
        assert AuditLog.objects.filter(action="test.denied").exists()


def test_anchor_detects_tail_truncation(world):
    from apps.audit.services import chain_anchor, verify_anchor

    record("test.x", actor=world.registrar)
    record("test.y", actor=world.registrar)
    anchor = chain_anchor()
    assert verify_anchor(anchor) == (True, "ok")
    record("test.z", actor=world.registrar)  # growth after the anchor is fine
    assert verify_anchor(anchor)[0]
    forged = {**anchor, "rows": anchor["rows"] - 1}
    assert verify_anchor(forged) == (False, "anchor signature invalid")
    with connection.cursor() as cursor:  # attacker truncates the tail, incl. the anchored head
        if connection.vendor == "postgresql":
            cursor.execute("SET LOCAL session_replication_role = 'replica'")
        cursor.execute("DELETE FROM audit_logs WHERE id >= %s", [anchor["last_id"]])
        if connection.vendor == "postgresql":
            cursor.execute("SET LOCAL session_replication_role = 'origin'")
    assert verify_chain()[0]  # the remaining chain still links...
    ok, reason = verify_anchor(anchor)
    assert not ok and "truncation" in reason  # ...but the anchor exposes the cut
