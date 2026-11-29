from django.core.management.base import BaseCommand, CommandError

from apps.privacy.services import RetentionAborted, apply_retention, retention_report


class Command(BaseCommand):
    help = ("Anonymise graduates whose academic records are older than RETENTION_YEARS (default 6, minimum 6). "
            "Dry run by default (prints counts only); pass --apply to change data. Aborts without changes if "
            "more than --max (RETENTION_MAX_PER_RUN, default 100) users qualify. "
            "Also runs daily via Celery beat (task privacy.retention_anonymise).")

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="Anonymise the eligible users (audited).")
        parser.add_argument("--max", type=int, default=None, help="Per-run cap (default RETENTION_MAX_PER_RUN).")

    def handle(self, *args, **options):
        if options["apply"]:
            try:
                self.stdout.write(f"Anonymised {apply_retention(max_per_run=options['max'])} user(s).")
            except RetentionAborted as exc:
                raise CommandError(str(exc)) from exc
        else:
            r = retention_report(max_per_run=options["max"])
            self.stdout.write(f"years={r['years']} cutoff={r['cutoff']} now_utc={r['now_utc']} cap={r['cap']}\n"
                              f"eligible={r['eligible']} held={r['held']} (dry run; use --apply)")
