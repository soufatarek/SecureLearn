"""Break-glass: recover a locked-out account from the server console (docs/SPEC.md section 12).

    python manage.py recover_account --user a@uni.example [--reactivate] [--reset-mfa]

Run on the server console (VPN only); console access is the control, as for ``grant_sysadmin``.
``--reset-mfa`` deletes every second factor and recovery code, clears ``mfa_enabled`` and revokes all sessions; the
owner then signs in with the password only and must re-enrol (enrolment code e-mailed, D26).
``--reactivate`` moves a SUSPENDED or LOCKED account back to ACTIVE and clears the lockout counters.
Each change is audited (actor_role SYSTEM) and raises a ``breakglass.*`` alert event. The user row is
locked first so an enrolment already in flight cannot add a factor behind the reset.
"""

from __future__ import annotations

import logging

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from apps.accounts.models import MfaFactor, RevokeReason, User, UserStatus
from apps.accounts.services import notifications, recovery
from apps.accounts.services.sessions import revoke_user_sessions
from apps.audit.services import Outcome, record

alert_logger = logging.getLogger("securelearn.security")

REACTIVATABLE = (UserStatus.SUSPENDED, UserStatus.LOCKED)


def _find(email: str) -> User | None:
    return User.objects.filter(email=User.objects.normalize_email(email)).first()


class Command(BaseCommand):
    help = "Break-glass account recovery: reset a user's MFA factors and/or reactivate the account."

    def add_arguments(self, parser):
        parser.add_argument("--user", required=True, help="Email of the account to recover")
        parser.add_argument("--reactivate", action="store_true", help="SUSPENDED/LOCKED -> ACTIVE")
        parser.add_argument("--reset-mfa", action="store_true", dest="reset_mfa",
                            help="Delete all MFA factors and revoke all sessions")

    def _deny(self, user: User | None, reason: str, message: str):
        record("account.recover", actor_role="SYSTEM", object_type="user",
               object_id=user.pk if user else "", outcome=Outcome.DENIED)
        alert_logger.warning("breakglass.denied", extra={"event": "breakglass.denied", "reason": reason})
        raise CommandError(message)

    def handle(self, *args, **opts):
        if not (opts["reactivate"] or opts["reset_mfa"]):
            raise CommandError("Nothing to do: pass --reactivate and/or --reset-mfa.")
        found = _find(opts["user"])
        if found is None:
            self._deny(None, "unknown_account", "No recoverable account with that email.")
        if found.status == UserStatus.DELETED:
            self._deny(found, "account_deleted", "No recoverable account with that email.")
        pk = found.pk

        if opts["reset_mfa"]:
            with transaction.atomic():
                user = User.objects.select_for_update(no_key=True).get(pk=pk)
                removed = MfaFactor.objects.filter(user=user).delete()[1].get("accounts.MfaFactor", 0)
                user.mfa_enabled = False
                user.save(update_fields=["mfa_enabled", "updated_at"])
                recovery.delete_all(user)  # old codes must not survive the reset (same atomic block)
                revoked = revoke_user_sessions(user, reason=RevokeReason.RECOVERY)
                record("mfa.reset", actor_role="SYSTEM", object_type="user", object_id=user.pk)
                transaction.on_commit(lambda: notifications.enqueue_security_email(pk, "mfa_changed"))
            alert_logger.critical("breakglass.mfa_reset", extra={
                "event": "breakglass.mfa_reset", "object_id": str(pk),
                "factors_removed": removed, "sessions_revoked": revoked,
            })
            self.stdout.write(self.style.SUCCESS(
                f"MFA reset: {removed} factor(s) removed, {revoked} session(s) revoked."))

        if opts["reactivate"]:
            with transaction.atomic():
                user = User.objects.select_for_update(no_key=True).get(pk=pk)
                previous = user.status
                if previous == UserStatus.ACTIVE:
                    self.stdout.write("Account is already ACTIVE; no change.")
                    return
                if previous not in REACTIVATABLE:  # DELETED (possibly changed since the first read)
                    raise CommandError("Account status cannot be reactivated.")
                user.status = UserStatus.ACTIVE
                user.failed_logins = 0
                user.locked_until = None
                user.save(update_fields=["status", "failed_logins", "locked_until", "updated_at"])
                record("user.status", actor_role="SYSTEM", object_type="user", object_id=user.pk)
            alert_logger.warning("breakglass.reactivate", extra={
                "event": "breakglass.reactivate", "object_id": str(pk), "previous_status": str(previous),
            })
            self.stdout.write(self.style.SUCCESS(f"Account reactivated ({previous} -> ACTIVE)."))
