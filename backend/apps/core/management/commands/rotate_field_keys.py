"""Re-encrypt every encrypted (``*_enc``) column with the ACTIVE field-encryption key.

Rotation procedure (docs/ops/key-rotation.md):
  1. generate a new key:   manage.py generate_keys --kid k2
  2. add it to FIELD_ENCRYPTION_KEYS next to the old one ("k1:...,k2:...") and set
     FIELD_ENCRYPTION_ACTIVE_KEY=k2, redeploy (old rows still decrypt with k1);
  3. run this command (safe to run repeatedly; resumable; idempotent);
  4. when ``--report`` shows no rows left on k1, remove k1 from the key set.

Properties
* Discovers every EncryptedTextField (and subclasses) on every installed model.
* Works in primary-key batches, one transaction per batch.
* Compare-and-swap write: a row changed concurrently is skipped (and picked up on the next run),
  so a concurrent application write is never overwritten with stale data.
* Plaintext is held only in memory for one row and is never logged or printed.
* Audited: one ``crypto.rotate_field_keys`` audit row per run (counts only, no data).
* Insert-only tables (grade_history): the owner role disables/enables the UPDATE trigger inside each batch
  transaction. Any other role (the backend runs as lms_app) skips the column, counts it as
  ``skipped_insert_only`` and the command fails with a pointer to the ``migrate`` service (table owner).
* Exit status is non-zero if any row failed to decrypt (e.g. unknown key id).
"""

from __future__ import annotations

from collections import Counter

from django.apps import apps
from django.core.management.base import BaseCommand, CommandError
from django.db import connection, transaction

from apps.audit.services import record
from apps.core import crypto
from apps.core.fields import EncryptedTextField


# Insert-only tables whose UPDATE trigger must be disabled (by the table owner only) while re-encrypting.
INSERT_ONLY_TRIGGERS = {"grade_history": "grade_history_insert_only"}


def _owns_table(table: str) -> bool:
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_get_userbyid(relowner) = current_user FROM pg_class WHERE oid = %s::regclass",
                       [table])
        return bool(cursor.fetchone()[0])


def _set_trigger(table: str, trigger: str, *, enabled: bool) -> None:
    """Both names are constants from INSERT_ONLY_TRIGGERS, never user input. Deferred FK checks are fired first:
    PostgreSQL refuses ALTER TABLE while trigger events are pending."""
    with connection.cursor() as cursor:
        cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        cursor.execute(f"ALTER TABLE {table} {'ENABLE' if enabled else 'DISABLE'} TRIGGER {trigger}")


def encrypted_fields():
    for model in apps.get_models():
        for field in model._meta.concrete_fields:
            if isinstance(field, EncryptedTextField):
                yield model, field


class Command(BaseCommand):
    help = "Re-encrypt all encrypted columns with the active key (batch, idempotent, audited)."

    def add_arguments(self, parser):
        parser.add_argument("--batch-size", type=int, default=500)
        parser.add_argument("--dry-run", action="store_true", help="Count rows to rotate, change nothing")
        parser.add_argument("--report", action="store_true", help="Only print rows per key id")

    def handle(self, *args, **opts):
        batch_size = opts["batch_size"]
        if not 1 <= batch_size <= 5000:
            raise CommandError("--batch-size must be between 1 and 5000")
        active_kid, _ = crypto.get_key_provider().active_key()
        totals: Counter[str] = Counter()
        for model, field in encrypted_fields():
            label = f"{model._meta.db_table}.{field.column}"
            per_kid: Counter[str] = Counter()
            stats = self._rotate_column(model, field, active_kid, batch_size, dry_run=opts["dry_run"] or opts["report"],
                                        per_kid=per_kid)
            totals.update(stats)
            kids = ", ".join(f"{k}={v}" for k, v in sorted(per_kid.items())) or "empty"
            if opts["report"]:
                self.stdout.write(f"{label}: {kids}")
            else:
                self.stdout.write(f"{label}: rotated={stats['rotated']} current={stats['current']} "
                                  f"skipped_concurrent={stats['concurrent']} failed={stats['failed']} "
                                  f"skipped_insert_only={stats['insert_only']}")

        if opts["report"]:
            return
        if not opts["dry_run"]:
            record("crypto.rotate_field_keys", actor_role="SYSTEM", object_type="encrypted_columns",
                   object_id=f"{active_kid}:rotated={totals['rotated']}:failed={totals['failed']}"
                              f":skipped_insert_only={totals['insert_only']}")
        self.stdout.write(self.style.SUCCESS(
            f"active key {active_kid}: rotated={totals['rotated']} already-current={totals['current']} "
            f"skipped-concurrent={totals['concurrent']} failed={totals['failed']} "
            f"skipped-insert-only={totals['insert_only']}"
            + (" (dry run)" if opts["dry_run"] else "")))
        if totals["failed"]:
            raise CommandError(f"{totals['failed']} value(s) could not be decrypted; no secrets were logged. "
                               "Check that every historic key id is still in FIELD_ENCRYPTION_KEYS.")
        if totals["insert_only"]:
            raise CommandError("grade_history needs the table owner: run rotate_field_keys through the migrate "
                               "service (docs/ops/key-rotation.md step 5)")

    def _rotate_column(self, model, field, active_kid, batch_size, *, dry_run, per_kid):
        stats: Counter[str] = Counter()
        manager = model._base_manager
        attname = field.attname
        last_pk = None
        trigger = INSERT_ONLY_TRIGGERS.get(model._meta.db_table) if connection.vendor == "postgresql" else None
        owner = bool(trigger) and not dry_run and _owns_table(model._meta.db_table)
        skip_writes = bool(trigger) and not dry_run and not owner
        while True:
            qs = manager.filter(**{f"{attname}__isnull": False}).order_by("pk")
            if last_pk is not None:
                qs = qs.filter(pk__gt=last_pk)
            rows = list(qs.values_list("pk", attname)[:batch_size])
            if not rows:
                return stats
            last_pk = rows[-1][0]
            with transaction.atomic():
                toggled = False  # trigger is disabled only for a batch that actually writes
                for pk, blob in rows:
                    blob = bytes(blob)
                    try:
                        kid = crypto.key_id_of(blob)
                    except (IndexError, UnicodeDecodeError):
                        stats["failed"] += 1
                        continue
                    per_kid[kid] += 1
                    if kid == active_kid:
                        stats["current"] += 1
                        continue
                    if dry_run:
                        stats["rotated"] += 1
                        continue
                    if skip_writes:
                        stats["insert_only"] += 1
                        continue
                    aad = field.aad_for(model(pk=pk))
                    try:
                        plaintext = crypto.decrypt(blob, aad)
                    except crypto.DecryptionError:
                        stats["failed"] += 1
                        continue
                    fresh = crypto.encrypt(plaintext, aad)
                    if owner and not toggled:
                        _set_trigger(model._meta.db_table, trigger, enabled=False)
                        toggled = True
                    changed = manager.filter(pk=pk, **{attname: blob}).update(**{attname: fresh})
                    stats["rotated" if changed else "concurrent"] += 1
                if toggled:
                    _set_trigger(model._meta.db_table, trigger, enabled=True)
