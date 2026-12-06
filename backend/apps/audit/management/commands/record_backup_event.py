"""Record a backup outcome in the audit log (D38). Called by the host backup scripts via ``docker compose exec``.

The row is written by the service actor ``SERVICE:backup`` and shows up on the CISO dashboard. It carries the
dump's SHA-256 (an id-like value), never a path or content.
"""

import re

from django.core.management.base import BaseCommand, CommandError

from apps.audit.services import Outcome, record

KINDS = ("dump", "base", "restore_test", "warm_copy")
STATUSES = ("ok", "failed")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class Command(BaseCommand):
    help = "Record a backup event: --kind {dump,base,restore_test,warm_copy} --status {ok,failed} [--sha256 HEX64]"

    def add_arguments(self, parser):
        parser.add_argument("--kind", required=True, choices=KINDS)
        parser.add_argument("--status", required=True, choices=STATUSES)
        parser.add_argument("--sha256", default="")

    def handle(self, *args, **options):
        sha256 = options["sha256"]
        if sha256 and not _SHA256.fullmatch(sha256):
            raise CommandError("--sha256 must be 64 lowercase hex characters")
        ok = options["status"] == "ok"
        record(f"backup.{options['kind']}.{options['status']}", actor=None, actor_role="SERVICE:backup",
               object_type="backup", object_id=sha256, outcome=Outcome.SUCCESS if ok else Outcome.ERROR)
        self.stdout.write(f"recorded backup.{options['kind']}.{options['status']}")
