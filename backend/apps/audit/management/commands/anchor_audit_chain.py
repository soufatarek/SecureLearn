import json

from django.core.management.base import BaseCommand

from apps.audit.services import chain_anchor


class Command(BaseCommand):
    help = ("Emit a signed audit-chain head (event 'audit.anchor') to the security log/SIEM and stdout. "
            "Runs hourly via Celery beat (task audit.anchor_audit_chain); this command is for manual runs.")

    def handle(self, *args, **options):
        self.stdout.write(json.dumps(chain_anchor()))
