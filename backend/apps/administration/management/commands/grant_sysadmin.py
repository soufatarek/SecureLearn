"""Break-glass: grant SYSADMIN under the two-person rule (docs/SPEC.md D13, section 8.2).

    python manage.py grant_sysadmin --user new@uni.example --approver1 a@uni.example --approver2 b@uni.example

Run on the server console (VPN only). Both approvers must be distinct, existing, ACTIVE users with an
active SYSADMIN grant, neither may be the grantee, and both re-enter their password (prompted; the
``APPROVER1_PASSWORD`` / ``APPROVER2_PASSWORD`` environment variables exist for automation and tests).
Every outcome is audited; a successful grant also raises the ``breakglass.grant`` critical alert event.
Failures return one generic message so the console cannot be used as a credential oracle.
"""

from __future__ import annotations

import getpass
import logging
import os

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.accounts.models import User, UserStatus
from apps.audit.services import Outcome, record
from apps.rbac.models import RoleCode, ScopeType, UserRole
from apps.rbac.services import grant_role

alert_logger = logging.getLogger("securelearn.security")
GENERIC_FAILURE = "Approval failed: check the accounts and credentials."


def _find(email: str) -> User | None:
    return User.objects.filter(email=User.objects.normalize_email(email)).first()


def _active_sysadmin_grant(user: User) -> bool:
    now = timezone.now()
    return (
        UserRole.objects.filter(user=user, role__code=RoleCode.SYSADMIN, valid_from__lte=now)
        .filter(Q(valid_to__isnull=True) | Q(valid_to__gt=now))
        .exists()
    )


class Command(BaseCommand):
    help = "Grant SYSADMIN to a user with the approval of two distinct existing SYSADMINs."

    def add_arguments(self, parser):
        parser.add_argument("--user", required=True, help="Email of the grantee")
        parser.add_argument("--approver1", required=True, help="Email of the first approving SYSADMIN")
        parser.add_argument("--approver2", required=True, help="Email of the second approving SYSADMIN")

    def _password(self, env_name: str, label: str) -> str:
        return os.environ.get(env_name) or getpass.getpass(f"Password for approver {label}: ")

    def _deny(self, grantee: User | None, reason: str):
        record("role.grant.sysadmin", actor_role="SYSTEM", object_type="user",
               object_id=grantee.pk if grantee else "", outcome=Outcome.DENIED)
        alert_logger.warning("breakglass.denied", extra={"event": "breakglass.denied", "reason": reason})
        raise CommandError(GENERIC_FAILURE)

    def handle(self, *args, **opts):
        grantee = _find(opts["user"])
        a1, a2 = _find(opts["approver1"]), _find(opts["approver2"])
        if grantee is None or a1 is None or a2 is None:
            self._deny(grantee, "unknown_account")
        if grantee.status != UserStatus.ACTIVE:
            self._deny(grantee, "grantee_inactive")
        if len({grantee.pk, a1.pk, a2.pk}) != 3:
            self._deny(grantee, "not_distinct")
        if _active_sysadmin_grant(grantee):
            raise CommandError("The user already holds SYSADMIN.")
        for approver in (a1, a2):
            if approver.status != UserStatus.ACTIVE or not _active_sysadmin_grant(approver):
                self._deny(grantee, "approver_not_sysadmin")

        pw1 = self._password("APPROVER1_PASSWORD", "1")
        pw2 = self._password("APPROVER2_PASSWORD", "2")
        ok1, ok2 = a1.check_password(pw1), a2.check_password(pw2)  # evaluate both: no early exit
        if not (ok1 and ok2):
            self._deny(grantee, "bad_credentials")

        with transaction.atomic():
            grant = grant_role(user=grantee, role_code=RoleCode.SYSADMIN, scope_type=ScopeType.UNIVERSITY,
                               granted_by=a1, via_permission="role.grant")
            record("role.grant.sysadmin", actor=a1, actor_role="SYSADMIN", object_type="user_role",
                   object_id=grant.pk)
            record("role.grant.sysadmin.approve", actor=a2, actor_role="SYSADMIN", object_type="user_role",
                   object_id=grant.pk)
        alert_logger.critical("breakglass.grant", extra={
            "event": "breakglass.grant", "object_id": str(grant.pk), "grantee_id": str(grantee.pk),
            "approver1_id": str(a1.pk), "approver2_id": str(a2.pk),
        })
        self.stdout.write(self.style.SUCCESS(f"SYSADMIN granted (grant id={grant.pk}). Enrol MFA at next login."))
