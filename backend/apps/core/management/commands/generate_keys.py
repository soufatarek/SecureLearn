from django.core.management.base import BaseCommand
from django.core.management.utils import get_random_secret_key

from apps.core.crypto import generate_key_b64


class Command(BaseCommand):
    help = "Print a fresh DJANGO_SECRET_KEY and a FIELD_ENCRYPTION_KEYS value (store them as secrets, never in Git)."

    def add_arguments(self, parser):
        parser.add_argument("--kid", default="k1", help="Key id for the new field-encryption key")

    def handle(self, *args, **opts):
        self.stdout.write(f"DJANGO_SECRET_KEY={get_random_secret_key()}")
        self.stdout.write(f"FIELD_ENCRYPTION_KEYS={opts['kid']}:{generate_key_b64()}")
        self.stdout.write(f"FIELD_ENCRYPTION_ACTIVE_KEY={opts['kid']}")
