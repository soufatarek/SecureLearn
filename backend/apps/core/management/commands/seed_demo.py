import os

from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from apps.core.demo import build_world


class Command(BaseCommand):
    help = "Create synthetic demo data (DEBUG only). Password from DEMO_PASSWORD env or --password."

    def add_arguments(self, parser):
        parser.add_argument("--password", default=os.environ.get("DEMO_PASSWORD"))
        parser.add_argument("--allow-non-debug", action="store_true",
                            help="Allow on a non-DEBUG staging system that holds only synthetic data")

    def handle(self, *args, **opts):
        if not settings.DEBUG and not opts["allow_non_debug"]:
            raise CommandError("seed_demo refuses to run when DEBUG is off (production safety).")
        password = opts["password"]
        if not password:
            raise CommandError("Provide --password or DEMO_PASSWORD (no default passwords exist).")
        try:
            validate_password(password)
        except ValidationError as exc:
            raise CommandError("; ".join(exc.messages)) from None
        world = build_world(password)
        self.stdout.write(self.style.SUCCESS("Demo data ready. Accounts (all share the given password):"))
        for key in ("sysadmin", "registrar", "hod_cs", "instructor_cs", "instructor_math", "auditor",
                    "student", "student_other"):
            self.stdout.write(f"  {key:16s} {getattr(world, key).email}")
