"""PostgreSQL-only: parallel refreshes serialise on the token row lock (select_for_update).

Real committed transactions in threads, so these need ``transaction=True`` and a real database."""

import threading

import pytest
from django.conf import settings
from django.db import connection, connections
from rest_framework.test import APIClient

from apps.accounts.models import RefreshToken, RevokeReason, UserSession
from apps.accounts.services.sessions import revoke_sessions

from .test_api_helpers import API, clear_state, login, make_user  # noqa: F401

COOKIE = settings.REFRESH_COOKIE_NAME


@pytest.fixture
def signed_in():
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL-only control (run via docker compose)")
    make_user()
    client = APIClient()
    assert login(client).status_code == 200
    return client


def _clone(client) -> APIClient:
    other = APIClient()
    for name, morsel in client.cookies.items():
        other.cookies[name] = morsel.value
    return other


def _run_parallel(*jobs):
    results, barrier = [None] * len(jobs), threading.Barrier(len(jobs))

    def wrap(i, job):
        try:
            barrier.wait(timeout=10)
            results[i] = job()
        finally:
            connections.close_all()

    threads = [threading.Thread(target=wrap, args=(i, job)) for i, job in enumerate(jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    return results


@pytest.mark.postgres
@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_two_parallel_refreshes_with_the_same_token_never_split_the_family(signed_in):
    a, b = _clone(signed_in), _clone(signed_in)
    ra, rb = _run_parallel(lambda: a.post(API + "refresh/", {}, format="json"),
                           lambda: b.post(API + "refresh/", {}, format="json"))
    # The row lock serialises them: the loser sees a just-rotated token, which is a benign retry (grace).
    assert sorted([ra.status_code, rb.status_code]) == [200, 200]
    assert UserSession.objects.get().revoked_at is None
    generations = sorted(RefreshToken.objects.values_list("generation", flat=True))
    assert generations == list(range(len(generations))) and len(generations) == 3
    assert RefreshToken.objects.filter(used_at__isnull=True).count() == 1  # exactly one live token


@pytest.mark.postgres
@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_refresh_racing_a_revoke_ends_revoked(signed_in):
    a = _clone(signed_in)
    row = UserSession.objects.get()
    results = _run_parallel(
        lambda: a.post(API + "refresh/", {}, format="json"),
        lambda: revoke_sessions(UserSession.objects.filter(pk=row.pk), RevokeReason.ADMIN),
    )
    assert results[0].status_code in (200, 401)
    row.refresh_from_db()
    assert row.revoked_at is not None and row.revoke_reason == RevokeReason.ADMIN
    # whichever order won, no token of the family works afterwards
    late = _clone(signed_in)
    assert late.post(API + "refresh/", {}, format="json").status_code == 401
