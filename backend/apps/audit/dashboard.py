"""CISO security dashboard figures (D38, SRS M10-02). Read-only aggregates over audit rows and a few tables.

Everything is computed from existing data; ``backups`` comes from rows written by the host backup scripts
through ``manage.py record_backup_event`` (actor role ``SERVICE:backup``).
"""

from __future__ import annotations

import datetime

from django.conf import settings
from django.db import connection
from django.db.models import Count
from django.db.models.functions import Coalesce, TruncHour
from django.utils import timezone

from apps.accounts.models import UserSession
from apps.assessment.models import ScanStatus, SubmissionFile

from .models import AuditLog, Outcome

ALLOWED_WINDOWS = (1, 24, 168)
DEFAULT_WINDOW = 24
MAX_BUCKETS = 24
SPIKE_FLOOR = 10
SPIKE_FACTOR = 3
ACTIVE_WINDOW = datetime.timedelta(minutes=15)
FAILED_LOGIN_ACTIONS = ("auth.login", "auth.mfa", "auth.mfa.recovery")
DUMP_MAX_AGE = datetime.timedelta(hours=26)
RESTORE_TEST_MAX_AGE = datetime.timedelta(days=35)


def _audit():
    return AuditLog.objects.using(settings.AUDIT_DB_ALIAS)


def _failed_logins(now, window: datetime.timedelta, hours: int) -> dict:
    since = now - window
    failed = _audit().filter(ts__gte=since, action__in=FAILED_LOGIN_ACTIONS, outcome=Outcome.DENIED)
    buckets = dict(failed.annotate(h=TruncHour("ts", tzinfo=datetime.timezone.utc))
                   .values_list("h").annotate(n=Count("id")))
    top = now.astimezone(datetime.timezone.utc).replace(minute=0, second=0, microsecond=0)
    by_hour = []
    for i in range(min(hours, MAX_BUCKETS) - 1, -1, -1):
        start = top - datetime.timedelta(hours=i)
        by_hour.append({"hour": start.isoformat(), "count": buckets.get(start, 0)})
    last_hour = failed.filter(ts__gte=now - datetime.timedelta(hours=1)).count()
    rest = failed.filter(ts__lt=now - datetime.timedelta(hours=1)).count()
    mean_rest = rest / (hours - 1) if hours > 1 else 0
    threshold = max(SPIKE_FLOOR, SPIKE_FACTOR * mean_rest)
    return {
        "total": failed.count(),
        "lockouts": _audit().filter(ts__gte=since, action="auth.lockout").count(),
        "by_hour": by_hour,
        "spike": last_hour > threshold,
        "spike_threshold": round(threshold, 2),
    }


def _active_sessions(now) -> dict:
    rows = (UserSession.objects.filter(revoked_at__isnull=True, expires_at__gt=now)
            .annotate(last_seen=Coalesce("last_refreshed_at", "created_at"))
            .filter(last_seen__gt=now - ACTIVE_WINDOW))
    return {"count": rows.count(), "users": rows.values("user_id").distinct().count()}


def _rbac_denials(since) -> dict:
    denied = _audit().filter(ts__gte=since, outcome=Outcome.DENIED).exclude(action__startswith="auth.")
    top = denied.values("action").annotate(n=Count("id")).order_by("-n", "action")[:5]
    return {"total": denied.count(), "top_actions": [{"action": r["action"], "count": r["n"]} for r in top]}


def _token_events(since) -> dict:
    counts = dict(_audit().filter(ts__gte=since, action__in=("auth.refresh.reuse", "auth.session.drift",
                                                             "auth.token.rejected"))
                  .values_list("action").annotate(n=Count("id")))
    return {"refresh_reuse": counts.get("auth.refresh.reuse", 0), "device_drift": counts.get("auth.session.drift", 0),
            "tokens_rejected": counts.get("auth.token.rejected", 0)}


def _uploads() -> dict:
    if connection.vendor == "postgresql":
        # RLS hides other people's files from the auditor; the SECURITY DEFINER function returns counts only.
        with connection.cursor() as cursor:  # nosemgrep -- SECURITY DEFINER aggregate, fixed SQL
            cursor.execute("SELECT scan_status, n FROM submission_file_scan_counts()")  # nosemgrep -- fixed SQL
            counts = {status: n for status, n in cursor.fetchall()}
    else:
        counts = dict(SubmissionFile.objects.values_list("scan_status").annotate(n=Count("id")))
    return {"pending": counts.get(ScanStatus.PENDING, 0), "clean": counts.get(ScanStatus.CLEAN, 0),
            "infected": counts.get(ScanStatus.INFECTED, 0)}


def _backup_status(kind: str, now, max_age: datetime.timedelta) -> dict:
    ok_action, failed_action = f"backup.{kind}.ok", f"backup.{kind}.failed"
    rows = _audit().filter(action__in=(ok_action, failed_action), actor_role="SERVICE:backup")
    latest = rows.order_by("-ts", "-id").first()
    last_ok = rows.filter(action=ok_action).order_by("-ts", "-id").first()
    last_ok_at = last_ok.ts if last_ok else None
    if latest is None:
        status = "UNKNOWN"
    elif latest.action == failed_action:
        status = "FAILED"
    else:
        status = "OK" if now - last_ok_at <= max_age else "STALE"
    return {"last_ok_at": last_ok_at.isoformat() if last_ok_at else None, "status": status}


def build(hours: int) -> dict:
    now = timezone.now()
    window = datetime.timedelta(hours=hours)
    return {
        "generated_at": now.isoformat(),
        "window_hours": hours,
        "failed_logins": _failed_logins(now, window, hours),
        "active_sessions": _active_sessions(now),
        "rbac_denials": _rbac_denials(now - window),
        "token_events": _token_events(now - window),
        "uploads": _uploads(),
        "backups": {"dump": _backup_status("dump", now, DUMP_MAX_AGE),
                    "restore_test": _backup_status("restore_test", now, RESTORE_TEST_MAX_AGE),
                    "warm_copy": _backup_status("warm_copy", now, DUMP_MAX_AGE)},
    }
