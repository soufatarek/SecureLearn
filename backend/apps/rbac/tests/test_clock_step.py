"""A backward clock step (NTP, VM resume) must not leave new grants inactive or revoked grants active."""
import datetime
from unittest import mock

import pytest
from django.utils import timezone

from apps.accounts.models import User
from apps.rbac.models import ScopeType, UserRole
from apps.rbac.services import grant_role, has_permission, invalidate_cache, revoke_grant

pytestmark = pytest.mark.django_db

PERM = "audit.view"
STEP = datetime.timedelta(seconds=1)


def _user(n):
    return User.objects.create_user(email=f"clock{n}@demo.securelearn.invalid", full_name="Clock Step")


def _grant(world, user, **kw):
    return grant_role(user=user, role_code="AUDITOR", scope_type=ScopeType.UNIVERSITY,
                      granted_by=world.sysadmin, **kw)


def _allowed(user):
    invalidate_cache(user)
    return has_permission(user, PERM)


def _step_back():
    real_now = timezone.now()
    return mock.patch("django.utils.timezone.now", lambda: real_now - STEP)


def test_new_grant_is_active_after_clock_steps_back(world):
    user = _user(1)
    _grant(world, user)  # created with the real clock
    with _step_back():
        assert _allowed(user)


def test_revoked_grant_stays_inactive_after_clock_steps_back(world):
    user = _user(2)
    g = _grant(world, user)
    revoke_grant(g, revoked_by=world.sysadmin)
    with _step_back():
        assert not _allowed(user)
    g.refresh_from_db()
    assert g.valid_to > g.valid_from


def test_revoke_under_stepped_clock_is_inactive_and_valid(world):
    user = _user(3)
    g = _grant(world, user)
    with _step_back():
        revoke_grant(g, revoked_by=world.sysadmin)
        g.refresh_from_db()
        assert g.valid_to > g.valid_from
        assert not _allowed(user)


def test_grant_revoked_immediately_after_creation(world):
    user = _user(4)
    with _step_back():
        g = _grant(world, user)
        revoke_grant(g, revoked_by=world.sysadmin)
        g.refresh_from_db()
        assert g.valid_to > g.valid_from
        assert not _allowed(user)
    assert not _allowed(user)


def test_future_dated_and_expired_grants_stay_denied(world):
    future, expired = _user(5), _user(6)
    real_now = timezone.now()
    _grant(world, future, valid_from=real_now + datetime.timedelta(hours=1))
    g = _grant(world, expired)
    UserRole.objects.filter(pk=g.pk).update(valid_from=real_now - datetime.timedelta(days=2),
                                            valid_to=real_now - datetime.timedelta(days=1))
    with _step_back():
        assert not _allowed(future)
        assert not _allowed(expired)
