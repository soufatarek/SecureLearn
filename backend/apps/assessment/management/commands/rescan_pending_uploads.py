"""Maintenance for coursework files: re-queue antivirus scans for files still PENDING (after a clamav outage) and
move orphaned files (stored but never recorded, older than 1 hour) to orphans/. Orphans are never deleted; every
move is logged by id. Interrupted partial writes (tmp/*.part) are deleted."""

from django.core.management.base import BaseCommand

from apps.assessment.services.uploads import cleanup_orphans
from apps.assessment.tasks import enqueue_pending_scans


class Command(BaseCommand):
    help = ("Queue a scan for every coursework file PENDING for more than --older-than seconds (default 300), "
            "then move orphaned stored files older than --orphan-age seconds (default 3600) to orphans/.")

    def add_arguments(self, parser):
        parser.add_argument("--older-than", type=int, default=300, help="minimum age in seconds")
        parser.add_argument("--orphan-age", type=int, default=3600, help="minimum age of an orphaned file in seconds")
        parser.add_argument("--no-cleanup", action="store_true", help="skip the orphan cleanup")

    def handle(self, *args, **options):
        queued = enqueue_pending_scans(max(0, options["older_than"]))
        self.stdout.write(f"queued {queued} scan(s)")
        if not options["no_cleanup"]:
            result = cleanup_orphans(max(60, options["orphan_age"]))
            self.stdout.write(f"moved {len(result['moved'])} orphan file(s) to orphans/, "
                              f"removed {len(result['removed_parts'])} partial write(s)")
