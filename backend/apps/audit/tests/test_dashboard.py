"""CISO security dashboard and record_backup_event (WP4e, D38)."""

import datetime
import hashlib

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import UserSession
from apps.audit.models import AuditLog, Outcome
from apps.audit.services import GENESIS_HASH, compute_hash

pytestmark = pytest.mark.django_db
URL = "audit:dashboard"


def _row(action, outcome=Outcome.DENIED, age=datetime.timedelta(minutes=5), actor=None, actor_role="",
         object_type="", object_id=""):
    """Insert an audit row with a chosen timestamp, hash-chained like record() does (audit rows are
    insert-only, so they are created whole, never edited afterwards)."""
    fields = {"ts": timezone.now() - age, "actor_id": getattr(actor, "pk", None), "actor_role": actor_role,
              "action": action, "object_type": object_type, "object_id": object_id, "ip": None, "outcome": outcome}
    prev = AuditLog.objects.order_by("-id").values_list("hash", flat=True).first() or GENESIS_HASH
    AuditLog(**fields, prev_hash=prev, hash=compute_hash(fields, prev)).save()


def _get(client, hours=None):
    return client.get(reverse(URL), {"hours": hours} if hours is not None else {})


def test_access_control(world, client_for, api_client):
    assert _get(api_client).status_code == 401
    for who in ("student", "instructor_cs", "hod_cs", "registrar"):
        assert _get(client_for(getattr(world, who))).status_code == 403, who
    assert _get(client_for(world.auditor)).status_code == 200
    assert _get(client_for(world.sysadmin)).status_code == 200


def test_shape_and_audit_of_the_view(world, client_for):
    res = _get(client_for(world.auditor))
    body = res.json()
    assert set(body) == {"generated_at", "window_hours", "failed_logins", "active_sessions", "rbac_denials",
                         "token_events", "uploads", "backups"}
    assert body["window_hours"] == 24
    assert set(body["failed_logins"]) == {"total", "lockouts", "by_hour", "spike", "spike_threshold"}
    assert len(body["failed_logins"]["by_hour"]) == 24
    assert body["uploads"] == {"pending": 0, "clean": 0, "infected": 0}
    assert body["backups"] == {"dump": {"last_ok_at": None, "status": "UNKNOWN"},
                               "restore_test": {"last_ok_at": None, "status": "UNKNOWN"},
                               "warm_copy": {"last_ok_at": None, "status": "UNKNOWN"}}
    assert AuditLog.objects.filter(action="audit.dashboard.view", actor=world.auditor).exists()


@pytest.mark.parametrize("hours", ["5", "0", "-1", "abc", "24.0", "", "168 "])
def test_bad_hours_is_400(world, client_for, hours):
    assert _get(client_for(world.auditor), hours).status_code == 400


def test_unknown_query_parameter_is_400(world, client_for):
    assert client_for(world.auditor).get(reverse(URL), {"hours": 24, "x": 1}).status_code == 400


@pytest.mark.parametrize("hours,buckets", [(1, 1), (24, 24), (168, 24)])
def test_windows_and_bucket_cap(world, client_for, hours, buckets):
    body = _get(client_for(world.auditor), hours).json()
    assert body["window_hours"] == hours and len(body["failed_logins"]["by_hour"]) == buckets


def test_counts_for_seeded_rows(world, client_for):
    for action in ("auth.login", "auth.mfa", "auth.mfa.recovery", "auth.login"):
        _row(action, actor=world.student)
    _row("auth.login", Outcome.SUCCESS)  # success: not a failure
    _row("auth.login", age=datetime.timedelta(hours=30))  # outside the 24 h window
    _row("auth.lockout", actor=world.student)
    _row("grade.edit", object_type="grade")
    _row("grade.edit", object_type="grade")
    _row("submission.view", object_type="submission")
    _row("auth.refresh.reuse")
    _row("auth.session.drift")
    _row("auth.session.drift")
    _row("auth.token.rejected")
    body = _get(client_for(world.auditor)).json()
    assert body["failed_logins"]["total"] == 4 and body["failed_logins"]["lockouts"] == 1
    assert sum(b["count"] for b in body["failed_logins"]["by_hour"]) == 4
    assert body["rbac_denials"]["total"] == 3
    assert body["rbac_denials"]["top_actions"][0] == {"action": "grade.edit", "count": 2}
    assert body["token_events"] == {"refresh_reuse": 1, "device_drift": 2, "tokens_rejected": 1}
    wide = _get(client_for(world.auditor), 168).json()
    assert wide["failed_logins"]["total"] == 5


def test_top_actions_is_capped_at_five(world, client_for):
    for i in range(7):
        _row(f"thing{i}.edit")
    top = _get(client_for(world.auditor)).json()["rbac_denials"]["top_actions"]
    assert len(top) == 5


def test_spike_flag_flips(world, client_for):
    auditor = client_for(world.auditor)
    for _ in range(10):
        _row("auth.login", age=datetime.timedelta(minutes=10))
    body = _get(auditor).json()["failed_logins"]
    assert body["total"] == 10 and body["spike"] is False and body["spike_threshold"] == 10  # > 10 is a spike
    _row("auth.login", age=datetime.timedelta(minutes=10))
    assert _get(auditor).json()["failed_logins"]["spike"] is True
    # a busy window raises the bar: 3 x the hourly mean of the rest of the window
    for _ in range(100):
        _row("auth.login", age=datetime.timedelta(hours=10))
    body = _get(auditor).json()["failed_logins"]
    assert body["spike_threshold"] == 13.04  # 3 x (100 rows / 23 hours)
    assert body["spike"] is False


def test_active_sessions_counts_recent_unrevoked_rows(world, client_for):
    now = timezone.now()
    fresh = UserSession.objects.create(user=world.student, session_key_hash="a" * 64,
                                       expires_at=now + datetime.timedelta(hours=1))
    UserSession.objects.create(user=world.student, session_key_hash="b" * 64,
                               expires_at=now + datetime.timedelta(hours=1), revoked_at=now)
    UserSession.objects.create(user=world.instructor_cs, session_key_hash="c" * 64,
                               expires_at=now - datetime.timedelta(minutes=1))
    idle = UserSession.objects.create(user=world.instructor_cs, session_key_hash="d" * 64,
                                      expires_at=now + datetime.timedelta(hours=1))
    UserSession.objects.filter(pk=idle.pk).update(created_at=now - datetime.timedelta(minutes=20))
    refreshed = UserSession.objects.create(user=world.hod_cs, session_key_hash="e" * 64,
                                           expires_at=now + datetime.timedelta(hours=1),
                                           last_refreshed_at=now - datetime.timedelta(minutes=2))
    UserSession.objects.filter(pk=refreshed.pk).update(created_at=now - datetime.timedelta(hours=3))
    body = _get(client_for(world.auditor)).json()
    # the auditor's own test login is a fresh session too
    assert body["active_sessions"] == {"count": 3, "users": 3}
    assert fresh.pk


def test_uploads_counts_all_time(world, client_for):
    from apps.assessment.models import Assignment, SubmissionFile

    assignment = Assignment.objects.create(offering=world.offering_cs, title="A", instructions="x",
                                           due_at=timezone.now() + datetime.timedelta(days=1), max_score=10)
    for scan in ("PENDING", "CLEAN", "CLEAN", "INFECTED"):
        SubmissionFile.objects.create(
            assignment=assignment, student=world.student, original_filename="a.pdf", extension="pdf",
            content_type="application/pdf", size_bytes=10, sha256="0" * 64, received_at=timezone.now(),
            scan_status=scan)
    body = _get(client_for(world.auditor)).json()
    assert body["uploads"] == {"pending": 1, "clean": 2, "infected": 1}


# --------------------------------------------------------------------------- backups
def _backup(kind, status, age):
    _row(f"backup.{kind}.{status}", Outcome.SUCCESS if status == "ok" else Outcome.ERROR, age=age,
         actor_role="SERVICE:backup", object_type="backup")


def _status(world, client_for, kind="dump"):
    return _get(client_for(world.auditor)).json()["backups"][kind]


def test_backup_status_ok_stale_failed_unknown(world, client_for):
    assert _status(world, client_for)["status"] == "UNKNOWN"
    _backup("dump", "ok", datetime.timedelta(hours=30))
    assert _status(world, client_for)["status"] == "STALE"
    _backup("dump", "ok", datetime.timedelta(hours=3))
    ok = _status(world, client_for)
    assert ok["status"] == "OK" and ok["last_ok_at"] is not None
    _backup("dump", "failed", datetime.timedelta(minutes=1))
    failed = _status(world, client_for)
    assert failed["status"] == "FAILED" and failed["last_ok_at"] == ok["last_ok_at"]
    _backup("dump", "ok", datetime.timedelta(seconds=10))  # a later success clears the failure
    assert _status(world, client_for)["status"] == "OK"


def test_restore_test_uses_a_35_day_threshold_and_ignores_other_kinds(world, client_for):
    _backup("base", "ok", datetime.timedelta(hours=1))
    assert _status(world, client_for, "dump")["status"] == "UNKNOWN"  # base backups do not count as dumps
    _backup("restore_test", "ok", datetime.timedelta(days=30))
    assert _status(world, client_for, "restore_test")["status"] == "OK"
    _backup("restore_test", "failed", datetime.timedelta(days=40))  # a failure older than the last ok does not matter
    assert _status(world, client_for, "restore_test")["status"] == "OK"
    _backup("restore_test", "ok", datetime.timedelta(seconds=1))
    from apps.audit.services import verify_chain

    assert verify_chain()[0] is True  # the seeded rows keep the hash chain intact


# --------------------------------------------------------------------------- record_backup_event
def test_record_backup_event_writes_a_service_row():
    digest = hashlib.sha256(b"x").hexdigest()
    call_command("record_backup_event", "--kind", "dump", "--status", "ok", "--sha256", digest)
    row = AuditLog.objects.get(action="backup.dump.ok")
    assert row.actor_id is None and row.actor_role == "SERVICE:backup"
    assert row.object_type == "backup" and row.object_id == digest and row.outcome == Outcome.SUCCESS
    call_command("record_backup_event", "--kind", "restore_test", "--status", "failed")
    failed = AuditLog.objects.get(action="backup.restore_test.failed")
    assert failed.outcome == Outcome.ERROR and failed.object_id == ""


@pytest.mark.parametrize("args", [
    ["--kind", "nope", "--status", "ok"],
    ["--kind", "dump", "--status", "maybe"],
    ["--kind", "dump", "--status", "ok", "--sha256", "xyz"],
    ["--kind", "dump", "--status", "ok", "--sha256", "A" * 64],
    ["--kind", "dump", "--status", "ok", "--sha256", "a" * 63],
    ["--kind", "dump"],
])
def test_record_backup_event_rejects_bad_arguments(args):
    with pytest.raises(CommandError):
        call_command("record_backup_event", *args)
    assert not AuditLog.objects.filter(action__startswith="backup.").exists()


def test_warm_copy_status_ok_stale_failed_unknown(world, client_for):
    assert _status(world, client_for, "warm_copy")["status"] == "UNKNOWN"
    _backup("dump", "ok", datetime.timedelta(hours=1))  # a local dump alone is not an immutable copy
    assert _status(world, client_for, "warm_copy")["status"] == "UNKNOWN"
    _backup("warm_copy", "ok", datetime.timedelta(hours=30))
    assert _status(world, client_for, "warm_copy")["status"] == "STALE"
    _backup("warm_copy", "ok", datetime.timedelta(hours=3))
    ok = _status(world, client_for, "warm_copy")
    assert ok["status"] == "OK" and ok["last_ok_at"] is not None
    _backup("warm_copy", "failed", datetime.timedelta(minutes=1))
    failed = _status(world, client_for, "warm_copy")
    assert failed["status"] == "FAILED" and failed["last_ok_at"] == ok["last_ok_at"]
    _backup("warm_copy", "ok", datetime.timedelta(seconds=10))
    assert _status(world, client_for, "warm_copy")["status"] == "OK"
    assert _status(world, client_for, "dump")["status"] == "OK"


def test_record_backup_event_accepts_warm_copy():
    digest = hashlib.sha256(b"y").hexdigest()
    call_command("record_backup_event", "--kind", "warm_copy", "--status", "ok", "--sha256", digest)
    assert AuditLog.objects.get(action="backup.warm_copy.ok").object_id == digest


def test_backup_status_ignores_rows_not_written_by_the_backup_service(world, client_for):
    _row("backup.warm_copy.ok", Outcome.SUCCESS, age=datetime.timedelta(hours=1), actor_role="SYSADMIN",
         object_type="backup")
    assert _status(world, client_for, "warm_copy")["status"] == "UNKNOWN"
