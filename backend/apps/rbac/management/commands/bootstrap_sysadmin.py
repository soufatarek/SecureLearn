"""Create the first System Administrator (the only grant with granted_by NULL).

    BOOTSTRAP_PASSWORD=... python manage.py bootstrap_sysadmin --email admin@uni.example --name "IT Admin"

Refuses to run if any SYSADMIN grant already exists: further admins must be granted
by an existing SYSADMIN (separation of duties). The action is audited.
"""

import getpass
import os

from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.core.validators import validate_email
from django.db import transaction

from apps.accounts.models import User
from apps.audit.services import record
from apps.rbac.models import ScopeType, UserRole
from apps.rbac.services import grant_role


class Command(BaseCommand):
    help = "Create the initial SYSADMIN account (one-time)."

    def add_arguments(self, parser):
        parser.add_argument("--email", required=True)
        parser.add_argument("--name", default="System Administrator")

    @transaction.atomic
    def handle(self, *args, **opts):
        if UserRole.objects.filter(role__code="SYSADMIN").exists():
            raise CommandError("A SYSADMIN grant already exists; use the admin API to grant further roles.")
        email = User.objects.normalize_email(opts["email"])
        try:
            validate_email(email)
        except ValidationError:
            raise CommandError("Enter a valid email address.") from None
        password = os.environ.get("BOOTSTRAP_PASSWORD") or getpass.getpass("Password: ")
        user = User(email=email, full_name=opts["name"])
        try:
            validate_password(password, user)
        except ValidationError as exc:
            raise CommandError("; ".join(exc.messages)) from None
        user.set_password(password)
        user.save()
        grant_role(user=user, role_code="SYSADMIN", scope_type=ScopeType.UNIVERSITY, granted_by=None)
        record("admin.bootstrap", actor_role="SYSTEM", object_type="user", object_id=user.pk)
        self.stdout.write(self.style.SUCCESS(f"SYSADMIN created (id={user.pk}). Enrol MFA at first login."))
