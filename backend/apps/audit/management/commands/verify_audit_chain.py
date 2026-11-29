import json

from django.core.management.base import BaseCommand, CommandError

from apps.audit.services import verify_anchor, verify_chain


class Command(BaseCommand):
    help = ("Verify the SHA-256 hash chain of audit_logs (exit code 1 on tampering). With --anchor, also "
            "check a previously exported anchor (JSON from anchor_audit_chain) to detect tail truncation.")

    def add_arguments(self, parser):
        parser.add_argument("--anchor", help="Anchor JSON string or path to a file containing it")

    def handle(self, *args, **options):
        ok, bad_id, checked = verify_chain()
        if not ok:
            raise CommandError(f"Audit chain BROKEN at id={bad_id} after {checked} valid rows")
        if options.get("anchor"):
            raw = options["anchor"]
            if not raw.lstrip().startswith("{"):
                with open(raw, encoding="utf-8") as fh:
                    raw = fh.read()
            good, reason = verify_anchor(json.loads(raw))
            if not good:
                raise CommandError(f"Audit anchor check FAILED: {reason}")
        self.stdout.write(self.style.SUCCESS(f"Audit chain OK ({checked} rows)"))
