"""Fixtures for the DAST suite (WP6): configuration, evidence writer and one logged-in client per role.

Sessions are session-scoped and reused (logins are paced and each TOTP step can only be used once). Tests that
destroy a session (logout, refresh replay, drift, CSRF revoke-others) log in their own fresh client as
``student_third`` or a dedicated account, so the cached clients stay valid for the whole run.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from lib.client import Client, Config  # noqa: E402
from lib.evidence import Evidence  # noqa: E402


def pytest_collection_modifyitems(config, items):
    # FUNC-01 locks an account and must run last; keep file order otherwise (pytest already runs in file order, this
    # also guards against a random-order plugin being installed).
    items.sort(key=lambda item: (item.fspath.basename == "test_func01_bruteforce.py"))


@pytest.fixture(scope="session")
def cfg() -> Config:
    config = Config.from_env()
    if not config.password or not config.totp_seed:
        pytest.exit("SL_PASSWORD and SL_TOTP_SEED must be set (the DEMO_PASSWORD / DEMO_TOTP_SEED of the seed)", 2)
    return config


@pytest.fixture(scope="session")
def evidence(cfg) -> Evidence:
    out = Path(os.environ.get("SL_EVIDENCE_DIR", "evidence-out"))
    ev = Evidence(out)
    ev.register(cfg.password, cfg.totp_seed)
    return ev




@pytest.fixture(scope="session")
def make_client(cfg, evidence):
    def factory(label: str, user_agent: str | None = None) -> Client:
        kwargs = {"user_agent": user_agent} if user_agent else {}
        return Client(cfg, evidence, label, **kwargs)
    return factory


@pytest.fixture(scope="session")
def sessions(make_client):
    """role key -> logged-in Client, created on first use."""
    cache: dict[str, Client] = {}

    def get(key: str) -> Client:
        if key not in cache:
            cache[key] = make_client(key).login(key)
        return cache[key]
    return get


@pytest.fixture()
def tag(request):
    """Label transcript lines with the running test (call tag(client...) at the start of a test)."""
    def apply(*clients: Client) -> None:
        for client in clients:
            client.test = request.node.name
    return apply


@pytest.fixture()
def fresh(make_client, request):
    """A new, separate login of an account whose session the test is free to destroy."""
    def make(key: str, label: str | None = None, user_agent: str | None = None) -> Client:
        client = make_client(label or f"{key}-fresh", user_agent)
        client.test = request.node.name
        return client.login(key)
    return make
