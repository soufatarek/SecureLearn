"""Synthetic demo data (D39). Demo-gated: needs settings.DEMO_TOOLS_ENABLED and a localhost FRONTEND_ORIGIN.

Idempotent and deterministic: fixed e-mails, get-or-create everywhere, a fixed random seed. With ``--totp`` every
staff account gets a pre-enrolled TOTP factor whose secret is derived from the DEMO_TOTP_SEED environment
variable (required, no default), so the oral-defence demo can sign in as staff without the e-mailed enrolment code.
"""

import base64
import hashlib
import hmac
import os
import random

import pyotp
from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from apps.accounts.models import MfaFactor, MfaType
from apps.audit.services import record
from apps.core.demo import STAFF_KEYS, build_extra_students, build_world
from apps.core.demo_guard import require_demo_tools

SEED = 20261213
TOTP_ISSUER = "SecureLearn-Demo"


def derive_totp_secret(seed: str, email: str) -> str:
    """Base32 TOTP secret = first 160 bits of HMAC-SHA256(seed, email). Same seed and e-mail, same secret."""
    digest = hmac.new(seed.encode(), email.encode(), hashlib.sha256).digest()[:20]
    return base64.b32encode(digest).decode()


class Command(BaseCommand):
    help = ("Create synthetic demo data (demo-gated). Password from DEMO_PASSWORD env or --password; "
            "--totp pre-enrols staff TOTP from DEMO_TOTP_SEED.")

    def add_arguments(self, parser):
        parser.add_argument("--password", default=os.environ.get("DEMO_PASSWORD"))
        parser.add_argument("--allow-non-debug", action="store_true",
                            help="Allow when DEBUG is off (the Docker stack runs prod-derived demo settings); "
                                 "the demo-tools gate still applies")
        parser.add_argument("--totp", action="store_true", help="Pre-enrol a TOTP factor for every staff account")

    def handle(self, *args, **opts):
        require_demo_tools()
        if not settings.DEBUG and not opts["allow_non_debug"]:
            raise CommandError("seed_demo refuses to run when DEBUG is off unless --allow-non-debug is given.")
        password = opts["password"]
        if not password:
            raise CommandError("Provide --password or DEMO_PASSWORD (no default passwords exist).")
        try:
            validate_password(password)
        except ValidationError as exc:
            raise CommandError("; ".join(exc.messages)) from None
        totp_seed = ""
        if opts["totp"]:
            totp_seed = os.environ.get("DEMO_TOTP_SEED", "")
            if not totp_seed:
                raise CommandError("--totp needs DEMO_TOTP_SEED in the environment (no default exists).")
        random.seed(SEED)
        world = build_world(password)
        extras = build_extra_students(world, password)
        self.stdout.write(self.style.SUCCESS("Demo data ready. Accounts (all share the given password):"))
        for key in (*STAFF_KEYS, "student", "student_other"):
            self.stdout.write(f"  {key:16s} {getattr(world, key).email}")
        for key, user in extras.items():
            self.stdout.write(f"  {key:16s} {user.email}")
        if opts["totp"]:
            self.stdout.write("Staff TOTP (pre-enrolled, demo only): e-mail, secret, otpauth URI")
            for key in STAFF_KEYS:
                self._enrol_totp(getattr(world, key), totp_seed)

    def _enrol_totp(self, user, seed: str) -> None:
        secret = derive_totp_secret(seed, user.email)
        with transaction.atomic():
            if user.mfa_factors.exists():
                self.stdout.write(f"  {user.email}  (already has a second factor, left unchanged)")
                return
            MfaFactor.objects.create(user=user, type=MfaType.TOTP, secret=secret)
            user.mfa_enabled = True
            user.save(update_fields=["mfa_enabled", "updated_at"])
            record("mfa.totp.enrol", actor=None, actor_role="SERVICE:demo-seed", object_type="user",
                   object_id=user.pk)
        uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=TOTP_ISSUER)
        self.stdout.write(f"  {user.email}  {secret}  {uri}")
