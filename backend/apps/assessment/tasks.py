import datetime
import logging

from celery import shared_task
from django.core.cache import cache
from django.db import connection, transaction
from django.utils import timezone

from apps.core.db import rls_user

from .models import ScanStatus, SubmissionFile
from .services import similarity
from .services.av import ScannerUnavailable, get_scanner

security_logger = logging.getLogger("securelearn.security")
SCANNER_ACTOR = "SERVICE:scanner"


@shared_task(name="assessment.compute_similarity")
def compute_similarity(assignment_id: str, user_id: str) -> int:
    """Runs as the instructor who triggered it so RLS shows only submissions they may see."""
    with rls_user(user_id):
        return similarity.compute(assignment_id)


SCAN_LOCK_SECONDS = 120
RESCAN_EXPIRES_SECONDS = 540  # a rescan is re-queued every 10 minutes: an unstarted one must not pile up


def _backoff(retries: int) -> int:
    return min(60 * 2 ** retries, 1800)


@shared_task(bind=True, name="assessment.scan_submission_file", max_retries=12, acks_late=True)
def scan_submission_file(self, file_id: str, student_id: str, retry_on_outage: bool = True) -> str:
    """Scan one coursework file with the antivirus (D34). Runs inside rls_user(student_id).

    Fail closed: if the scanner gives no verdict the row stays PENDING (never downloadable) and the task is retried
    with exponential backoff (60 s up to 30 min, 12 times). Tasks queued by the periodic rescan pass
    ``retry_on_outage=False``: the next rescan is the retry. A per-file cache lock stops two workers scanning
    (and quarantining) the same file at once. Returns the resulting status."""
    lock_key = f"scan:{file_id}"
    if not cache.add(lock_key, 1, timeout=SCAN_LOCK_SECONDS):
        return "LOCKED"
    try:
        return _scan(file_id, student_id)
    except ScannerUnavailable as exc:
        if retry_on_outage:
            raise self.retry(exc=exc, countdown=_backoff(self.request.retries))
        raise
    finally:
        cache.delete(lock_key)


def _scan(file_id: str, student_id: str) -> str:
    from apps.audit.services import Outcome, record

    from .services import uploads

    with rls_user(student_id):
        with transaction.atomic():
            row = SubmissionFile.objects.select_for_update().filter(pk=file_id).first()
            if row is None or row.scan_status != ScanStatus.PENDING:
                return row.scan_status if row else "MISSING"
            row.scan_attempts += 1  # committed even when the scanner then fails
            row.save(update_fields=["scan_attempts", "updated_at"])
            path = uploads.path_for(row)
        result = get_scanner().scan_path(path)  # ScannerUnavailable propagates: row stays PENDING
        with transaction.atomic():
            row = SubmissionFile.objects.select_for_update().get(pk=file_id)
            if row.scan_status != ScanStatus.PENDING:
                return row.scan_status
            row.scanned_at = timezone.now()
            if result.verdict == "CLEAN":
                # Second half of the verdict: only this worker moves a file into clean/, and the download serves
                # clean/ alone. A rollback after the move leaves the row PENDING; path_for() finds the file in
                # clean/ and the next scan completes the promotion.
                uploads.promote(row)
                row.scan_status = ScanStatus.CLEAN
                row.save(update_fields=["scan_status", "scanned_at", "updated_at"])
                record("submission_file.scan_clean", actor=None, actor_role=SCANNER_ACTOR,
                       object_type="submission_file", object_id=row.pk)
            else:
                uploads.quarantine(row)
                row.scan_status = ScanStatus.INFECTED
                row.scan_signature = result.signature
                row.save(update_fields=["scan_status", "scan_signature", "scanned_at", "updated_at"])
                record("submission_file.quarantine", actor=None, actor_role=SCANNER_ACTOR,
                       object_type="submission_file", object_id=row.pk, outcome=Outcome.DENIED)
                security_logger.warning("upload quarantined", extra={
                    "event": "upload.malware", "file_id": str(row.pk), "signature": result.signature})
        return row.scan_status


def pending_file_refs(older_than_seconds: int = 300) -> list[tuple[str, str]]:
    """(file_id, student_id) of files PENDING for longer than ``older_than_seconds``. On Postgres this goes
    through the SECURITY DEFINER function (the worker has no RLS view of other students' rows)."""
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:  # nosemgrep -- SECURITY DEFINER lookup, fixed SQL
            cursor.execute("SELECT id, student_id FROM pending_submission_file_refs(%s)",  # nosemgrep -- fixed SQL, bound parameter
                           [older_than_seconds])
            return [(str(i), str(s)) for i, s in cursor.fetchall()]
    cutoff = timezone.now() - datetime.timedelta(seconds=older_than_seconds)
    rows = SubmissionFile.objects.filter(scan_status=ScanStatus.PENDING, received_at__lt=cutoff)
    return [(str(i), str(s)) for i, s in rows.order_by("received_at").values_list("id", "student_id")[:200]]


def enqueue_pending_scans(older_than_seconds: int = 300) -> int:
    refs = pending_file_refs(older_than_seconds)
    for file_id, student_id in refs:
        scan_submission_file.apply_async((file_id, student_id, False), expires=RESCAN_EXPIRES_SECONDS)
    return len(refs)


@shared_task(name="assessment.rescan_pending")
def rescan_pending() -> int:
    """Beat, every 10 minutes: re-queue files stuck PENDING (scanner outage, lost task)."""
    return enqueue_pending_scans(300)
