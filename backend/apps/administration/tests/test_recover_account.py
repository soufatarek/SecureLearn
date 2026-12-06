import logging

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

from apps.accounts.models import MfaFactor, MfaType, User, UserSession
from apps.accounts.tests.test_api_helpers import add_totp
from apps.audit.models import AuditLog, Outcome

pytestmark = pytest.mark.django_db


def run(email, **flags):
    call_command("recover_account", user=email, **flags)


def _session(user):
    return UserSession.objects.create(
        user=user, session_key_hash="h" * 64, expires_at=timezone.now() + timezone.timedelta(hours=1))


def test_reset_mfa_deletes_factors_clears_flag_revokes_sessions_and_audits(world, caplog):
    user = world.registrar
    add_totp(user)
    MfaFactor.objects.create(user=user, type=MfaType.WEBAUTHN, secret="{}", credential_id="cred-1")
    sess = _session(user)
    with caplog.at_level(logging.WARNING, logger="securelearn.security"):
        run(user.email.upper(), reset_mfa=True)
    user.refresh_from_db()
    sess.refresh_from_db()
    assert not MfaFactor.objects.filter(user=user).exists()
    assert user.mfa_enabled is False
    assert sess.revoked_at is not None
    row = AuditLog.objects.get(action="mfa.reset", object_id=str(user.pk))
    assert row.actor_role == "SYSTEM"
    assert any(r.levelno == logging.CRITICAL and getattr(r, "event", "") == "breakglass.mfa_reset" for r in caplog.records)
    assert any(r.getMessage() == "breakglass.mfa_reset" for r in caplog.records)


def test_reactivate_suspended_sets_active_clears_lockout_and_audits(world, caplog):
    user = world.registrar
    user.status = "SUSPENDED"
    user.failed_logins = 7
    user.locked_until = timezone.now() + timezone.timedelta(hours=1)
    user.save()
    with caplog.at_level(logging.WARNING, logger="securelearn.security"):
        run(user.email, reactivate=True)
    user.refresh_from_db()
    assert user.status == "ACTIVE" and user.failed_logins == 0 and user.locked_until is None
    assert AuditLog.objects.filter(action="user.status", object_id=str(user.pk), actor_role="SYSTEM").exists()
    assert any(getattr(r, "event", "") == "breakglass.reactivate" for r in caplog.records)


def test_reactivate_already_active_is_a_noop(world):
    before = AuditLog.objects.count()
    run(world.registrar.email, reactivate=True)
    assert AuditLog.objects.count() == before


def test_deleted_account_is_refused(world):
    user = world.registrar
    user.status = "DELETED"
    user.save()
    with pytest.raises(CommandError):
        run(user.email, reactivate=True, reset_mfa=True)
    user.refresh_from_db()
    assert user.status == "DELETED"


def test_unknown_email_is_refused(world):
    with pytest.raises(CommandError):
        run("ghost@demo.securelearn.invalid", reactivate=True)


def test_no_flag_is_refused(world):
    with pytest.raises(CommandError):
        run(world.registrar.email)
    assert User.objects.filter(pk=world.registrar.pk).exists()


def _spy_lock(monkeypatch):
    from django.db.models import QuerySet

    locked = []
    real = QuerySet.select_for_update
    monkeypatch.setattr(QuerySet, "select_for_update",
                        lambda self, *a, **k: locked.append(self.model) or real(self, *a, **k))
    return locked


def test_reset_mfa_locks_user_row_and_notifies_owner(world, monkeypatch, django_capture_on_commit_callbacks):
    from apps.accounts.services import notifications

    user = world.registrar
    add_totp(user)
    sent = []
    locked = _spy_lock(monkeypatch)
    monkeypatch.setattr(notifications, "enqueue_security_email", lambda uid, kind: sent.append((uid, kind)))
    with django_capture_on_commit_callbacks(execute=True):
        run(user.email, reset_mfa=True)
    assert User in locked
    assert sent == [(user.pk, "mfa_changed")]


def test_reactivate_locks_user_row(world, monkeypatch):
    user = world.registrar
    user.status = "LOCKED"
    user.save()
    locked = _spy_lock(monkeypatch)
    run(user.email, reactivate=True)
    assert User in locked


def test_refusals_are_audited_and_alerted(world, caplog):
    deleted = world.registrar
    deleted.status = "DELETED"
    deleted.save()
    with caplog.at_level(logging.WARNING, logger="securelearn.security"):
        with pytest.raises(CommandError):
            run("ghost@demo.securelearn.invalid", reactivate=True)
        with pytest.raises(CommandError):
            run(deleted.email, reset_mfa=True)
    rows = AuditLog.objects.filter(action="account.recover", outcome=Outcome.DENIED, actor_role="SYSTEM")
    assert rows.count() == 2
    assert sum(getattr(r, "event", "") == "breakglass.denied" for r in caplog.records) == 2


def test_reset_mfa_also_deletes_recovery_codes(world):
    from apps.accounts.models import MfaRecoveryCode
    from apps.accounts.services import recovery

    user = world.registrar
    add_totp(user)
    recovery.generate(user)
    assert MfaRecoveryCode.objects.filter(user=user).count() == 10
    run(user.email, reset_mfa=True)
    assert not MfaRecoveryCode.objects.filter(user=user).exists()
