import logging

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from apps.accounts.models import User
from apps.audit.models import AuditLog, Outcome
from apps.rbac.models import UserRole
from apps.rbac.services import grant_role

pytestmark = pytest.mark.django_db

PW1, PW2 = "approver-one-passphrase-1", "approver-two-passphrase-2"


@pytest.fixture
def setup(world, monkeypatch):
    second = User.objects.create_user(email="admin2@demo.securelearn.invalid", full_name="Second Admin")
    grant_role(user=second, role_code="SYSADMIN", scope_type="UNIVERSITY", granted_by=world.sysadmin)
    world.sysadmin.set_password(PW1)
    world.sysadmin.save()
    second.set_password(PW2)
    second.save()
    monkeypatch.setenv("APPROVER1_PASSWORD", PW1)
    monkeypatch.setenv("APPROVER2_PASSWORD", PW2)
    return world, second


def run(user, a1, a2):
    call_command("grant_sysadmin", user=user.email, approver1=a1.email, approver2=a2.email)


def test_two_person_grant_succeeds_and_alerts(setup, caplog):
    world, second = setup
    grantee = world.registrar
    with caplog.at_level(logging.CRITICAL, logger="securelearn.security"):
        run(grantee, world.sysadmin, second)
    grant = UserRole.objects.get(user=grantee, role__code="SYSADMIN")
    assert grant.granted_by_id == world.sysadmin.pk
    assert AuditLog.objects.filter(action="role.grant.sysadmin", object_id=str(grant.pk)).exists()
    assert AuditLog.objects.filter(action="role.grant.sysadmin.approve", actor=second).exists()
    assert any(r.levelno == logging.CRITICAL and getattr(r, "event", "") == "breakglass.grant" for r in caplog.records)
    assert PW1 not in caplog.text and PW2 not in caplog.text


def test_same_approver_twice_is_refused(setup):
    world, _ = setup
    with pytest.raises(CommandError):
        run(world.registrar, world.sysadmin, world.sysadmin)
    assert not UserRole.objects.filter(user=world.registrar, role__code="SYSADMIN").exists()
    assert AuditLog.objects.filter(action="role.grant.sysadmin", outcome=Outcome.DENIED).exists()


def test_grantee_cannot_be_an_approver(setup):
    world, second = setup
    with pytest.raises(CommandError):
        run(second, world.sysadmin, second)
    with pytest.raises(CommandError):
        run(world.sysadmin, world.sysadmin, second)


def test_non_sysadmin_approver_is_refused(setup):
    world, second = setup
    with pytest.raises(CommandError):
        run(world.student, world.sysadmin, world.registrar)


def test_wrong_password_is_refused_with_generic_message(setup, monkeypatch):
    world, second = setup
    monkeypatch.setenv("APPROVER2_PASSWORD", "wrong-password-entirely")
    with pytest.raises(CommandError) as exc:
        run(world.registrar, world.sysadmin, second)
    assert "Approval failed" in str(exc.value)
    assert not UserRole.objects.filter(user=world.registrar, role__code="SYSADMIN").exists()


def test_unknown_account_and_suspended_approver_refused(setup):
    world, second = setup
    ghost = User(email="ghost@demo.securelearn.invalid")
    with pytest.raises(CommandError):
        run(ghost, world.sysadmin, second)
    second.status = "SUSPENDED"
    second.save()
    with pytest.raises(CommandError):
        run(world.registrar, world.sysadmin, second)
