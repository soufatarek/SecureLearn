"""PostgreSQL-only: a recovery code is single use even when two sign-ins race with it (row lock, D37)."""

import pytest
from django.db import connection
from rest_framework.test import APIClient

from apps.accounts.models import MfaRecoveryCode
from apps.accounts.services import recovery

from .test_api_helpers import API, add_totp, clear_state, login, make_user  # noqa: F401
from .test_refresh_concurrency import _run_parallel


@pytest.mark.postgres
@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_two_parallel_logins_with_the_same_recovery_code_only_one_wins():
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL-only control (run via docker compose)")
    user = make_user()
    add_totp(user)
    codes = recovery.generate(user)
    clients = []
    for _ in range(2):
        client = APIClient()
        assert login(client).json()["mfa_required"] is True
        clients.append(client)

    def use(client):
        return lambda: client.post(API + "login/mfa/recovery/", {"code": codes[0]}, format="json").status_code

    statuses = _run_parallel(use(clients[0]), use(clients[1]))
    assert sorted(statuses) == [200, 400]
    assert MfaRecoveryCode.objects.filter(user=user, used_at__isnull=False).count() == 1
    assert recovery.remaining(user) == 9
