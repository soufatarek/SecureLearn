"""The one audit helper every app calls.

    from apps.audit.services import record, Outcome
    record("grade.publish", request=request, object_type="grade", object_id=grade.pk)
    record("auth.login", request=request, actor=user, outcome=Outcome.DENIED)

Semantics (an entry must never claim SUCCESS for a rolled-back change, and a DENIED or
ERROR entry must survive the request's rollback):
* Separate audit connection (prod, AUDIT_DB_ALIAS="audit"): SUCCESS inside a transaction
  is written on commit; DENIED/ERROR raised during a request are buffered (as below) and
  written on the audit connection after the view transaction; outside a request/transaction
  they are written immediately.
* Shared connection (SQLite dev, tests; AUDIT_DB_ALIAS="default"): SUCCESS is written
  immediately in the caller's transaction (atomic with the change). DENIED/ERROR raised
  during a request are buffered and written by AuditFlushMiddleware after the view's
  transaction has ended (DRF marks it for rollback on errors).
* Tests: entries appear immediately (shared connection), no on_commit capture needed.
* Each entry stores prev_hash and hash = SHA-256(canonical JSON of the entry + prev_hash).
  A Postgres advisory lock serialises writers so the chain stays linear.
* Never pass secrets, tokens, answers or personal data: only ids and action names.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging

from django.conf import settings
from django.db import connections, transaction
from django.utils import timezone

from apps.core.context import get_context

from .models import AuditLog, Outcome

__all__ = ["record", "verify_chain", "Outcome", "GENESIS_HASH"]

logger = logging.getLogger("securelearn.security")
GENESIS_HASH = "0" * 64
DENIAL_AUDITED_ATTR = "_sl_denial_audited"
_ADVISORY_LOCK_KEY = 0x5EC_A0D1  # arbitrary constant for the audit chain
_pending: contextvars.ContextVar[list | None] = contextvars.ContextVar("sl_audit_pending", default=None)


def compute_hash(fields: dict, prev_hash: str) -> str:
    payload = {
        "ts": fields["ts"].isoformat(),
        "actor_id": str(fields["actor_id"]) if fields["actor_id"] else None,
        "actor_role": fields["actor_role"] or "",
        "action": fields["action"],
        "object_type": fields["object_type"] or "",
        "object_id": fields["object_id"] or "",
        "ip": fields["ip"] or None,
        "outcome": fields["outcome"],
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _failure_extra(fields: dict) -> dict:
    """Identifiers only (never secrets) so a lost audit entry can be reconstructed from the log."""
    return {"event": fields["action"], "actor_id": str(fields["actor_id"]) if fields["actor_id"] else None,
            "object_type": fields["object_type"], "object_id": fields["object_id"],
            "outcome": fields["outcome"], "ts": fields["ts"].isoformat()}


def _write(fields: dict) -> AuditLog:
    alias = settings.AUDIT_DB_ALIAS
    with transaction.atomic(using=alias):
        if connections[alias].vendor == "postgresql":
            with connections[alias].cursor() as cursor:  # nosemgrep -- audit-chain advisory lock (foundation)
                if alias != "default":  # fail the audit write rather than freeze every writer on a lock conflict
                    cursor.execute("SET LOCAL lock_timeout = '5s'")  # nosemgrep
                cursor.execute("SELECT pg_advisory_xact_lock(%s)", [_ADVISORY_LOCK_KEY])  # nosemgrep
        prev = AuditLog.objects.using(alias).order_by("-id").values_list("hash", flat=True).first()
        prev_hash = prev or GENESIS_HASH
        entry = AuditLog(**fields, prev_hash=prev_hash, hash=compute_hash(fields, prev_hash))
        entry.save(using=alias)
    logger.info("audit", extra={"event": fields["action"], "outcome": fields["outcome"],
                                "object_type": fields["object_type"], "object_id": fields["object_id"],
                                "actor_role": fields["actor_role"]})
    return entry


def record(action: str, *, request=None, actor=None, actor_role: str | None = None,
           object_type: str = "", object_id="", outcome: str = Outcome.SUCCESS, ip: str | None = None) -> None:
    if request is not None and outcome == Outcome.DENIED:
        try:  # tells the global exception handler this refusal is already in the audit log
            setattr(request, DENIAL_AUDITED_ATTR, True)
        except AttributeError:
            pass
    if actor is None and request is not None:
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            actor = user
    if actor_role is None:
        roles = getattr(request, "rbac_roles", None) if request is not None else None
        actor_role = ",".join(roles) if roles else ""
    ctx = get_context()
    if ip is None:
        ip = getattr(request, "client_ip", None) if request is not None else ctx.ip
    fields = {
        "ts": timezone.now(),
        "actor_id": getattr(actor, "pk", None),
        "actor_role": actor_role[:128],
        "action": action[:100],
        "object_type": (object_type or "")[:64],
        "object_id": str(object_id or "")[:64],
        "ip": ip,
        "outcome": outcome,
    }

    alias = settings.AUDIT_DB_ALIAS
    in_txn = connections["default"].in_atomic_block
    buffer = _pending.get()
    if outcome != Outcome.SUCCESS and in_txn and buffer is not None:
        # Flushed by AuditFlushMiddleware after the view transaction. With a separate audit
        # connection an immediate write would deadlock on the audit_logs.actor_id FK (KEY SHARE
        # on a user row the open view transaction may hold FOR UPDATE).
        buffer.append(fields)
        return
    if alias != "default":
        if outcome == Outcome.SUCCESS and in_txn:
            def _on_commit():
                fields["ts"] = timezone.now()
                try:
                    _write(fields)
                except Exception:  # change already committed: alert loudly, never mask the response
                    logger.critical("audit write failed after commit", extra=_failure_extra(fields), exc_info=True)

            transaction.on_commit(_on_commit)
        else:
            _write(fields)
        return
    _write(fields)


def flush_pending() -> None:
    buffer = _pending.get()
    if not buffer:
        return
    while buffer:
        fields = buffer.pop(0)
        try:
            _write(fields)
        except Exception:
            logger.critical("buffered audit write failed", extra=_failure_extra(fields), exc_info=True)


class AuditFlushMiddleware:
    """Opens a per-request buffer for DENIED/ERROR entries (both shared-connection and separate
    audit-connection modes) and writes them once the view's ATOMIC_REQUESTS transaction is over."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        token = _pending.set([])
        try:
            return self.get_response(request)
        finally:
            flush_pending()
            _pending.reset(token)


def verify_chain(using: str | None = None) -> tuple[bool, int | None, int]:
    """Recompute the chain. Returns (ok, first_bad_id, rows_checked)."""
    alias = using or settings.AUDIT_DB_ALIAS
    prev_hash = GENESIS_HASH
    checked = 0
    for row in AuditLog.objects.using(alias).order_by("id").iterator(chunk_size=2000):
        fields = {
            "ts": row.ts, "actor_id": row.actor_id, "actor_role": row.actor_role, "action": row.action,
            "object_type": row.object_type, "object_id": row.object_id, "ip": row.ip, "outcome": row.outcome,
        }
        if row.prev_hash != prev_hash or row.hash != compute_hash(fields, prev_hash):
            return False, row.id, checked
        prev_hash = row.hash
        checked += 1
    return True, None, checked


# --------------------------------------------------------------------------- chain-head anchoring
# The hash chain detects edits and deletions *inside* the log, but not removal of the newest rows
# (tail truncation). Periodically emitting a signed head line to the SIEM (separate host) closes
# that gap: verification compares the live log with the last exported anchor.
def _anchor_key() -> bytes:
    return (getattr(settings, "AUDIT_ANCHOR_KEY", None) or settings.SECRET_KEY).encode("utf-8")


def sign_anchor(last_id: int, last_hash: str, rows: int, ts: str) -> str:
    import hmac

    message = f"{last_id}|{last_hash}|{rows}|{ts}".encode("utf-8")
    return hmac.new(_anchor_key(), message, hashlib.sha256).hexdigest()


def chain_anchor(using: str | None = None) -> dict:
    """Signed description of the current chain head. Emitted as a security log event."""
    alias = using or settings.AUDIT_DB_ALIAS
    qs = AuditLog.objects.using(alias)
    head = qs.order_by("-id").values("id", "hash").first() or {"id": 0, "hash": GENESIS_HASH}
    rows = qs.count()
    ts = timezone.now().isoformat()
    anchor = {"last_id": head["id"], "last_hash": head["hash"], "rows": rows, "ts": ts}
    anchor["signature"] = sign_anchor(head["id"], head["hash"], rows, ts)
    logger.info("audit chain anchor", extra={"event": "audit.anchor", **anchor})
    return anchor


def verify_anchor(anchor: dict, using: str | None = None) -> tuple[bool, str]:
    """Check a previously exported anchor against the live log: authentic signature, the anchored
    row still exists with the same hash, and the log has not shrunk since."""
    import hmac

    try:
        expected = sign_anchor(int(anchor["last_id"]), str(anchor["last_hash"]), int(anchor["rows"]), str(anchor["ts"]))
    except (KeyError, TypeError, ValueError):
        return False, "malformed anchor"
    if not hmac.compare_digest(expected, str(anchor.get("signature", ""))):
        return False, "anchor signature invalid"
    alias = using or settings.AUDIT_DB_ALIAS
    qs = AuditLog.objects.using(alias)
    if int(anchor["last_id"]) and not qs.filter(id=anchor["last_id"], hash=anchor["last_hash"]).exists():
        return False, "anchored head row missing or altered (truncation or tampering)"
    if qs.filter(id__lte=anchor["last_id"]).count() < int(anchor["rows"]):
        return False, "rows up to the anchor were removed"
    return True, "ok"
