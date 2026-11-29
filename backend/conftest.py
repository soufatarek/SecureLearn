"""Shared pytest fixtures for every app's tests (FROZEN; add app-specific fixtures in
apps/<app>/tests/conftest.py)."""

import pytest
from django.db import connection
from rest_framework.test import APIClient

from apps.core.demo import build_world
from apps.core.testing import login


@pytest.fixture
def world(db):
    """Synthetic university: see apps.core.demo.World for the attributes."""
    return build_world(password=None)


@pytest.fixture
def api_client():
    return APIClient()


@pytest.fixture
def csrf_client():
    """APIClient that enforces CSRF like a real browser session would."""
    return APIClient(enforce_csrf_checks=True)


@pytest.fixture
def client_for():
    """client_for(user) -> APIClient logged in through the real session policy."""

    def _make(user, *, enforce_csrf=False):
        client = APIClient(enforce_csrf_checks=enforce_csrf)
        login(client, user)
        return client

    return _make


@pytest.fixture
def postgres_only(db):
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL-only control (run via docker compose)")
