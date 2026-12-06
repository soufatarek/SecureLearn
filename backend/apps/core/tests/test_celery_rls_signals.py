"""Celery task boundaries clear the session-scoped RLS user (DB connections persist across tasks)."""

import logging
from unittest import mock

import pytest
from celery.signals import task_postrun, task_prerun
from django.db import connection

from apps.core.db import clear_rls_user
from config import celery as celery_config


def test_signal_handlers_are_connected():
    for signal in (task_prerun, task_postrun):
        assert any(receiver is celery_config.clear_rls_user_signal for _key, receiver in signal.receivers)


def test_handlers_call_clear_rls_user_on_signal_send():
    with mock.patch("apps.core.db.clear_rls_user") as clear:
        task_prerun.send(sender=None, task_id="t", task=None, args=(), kwargs={})
        task_postrun.send(sender=None, task_id="t", task=None, args=(), kwargs={}, retval=None, state="SUCCESS")
    assert clear.call_count == 2


def test_clear_rls_user_warns_inside_atomic_block(db, caplog):
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL-only")
    with caplog.at_level(logging.WARNING, logger="apps.core.db"):
        clear_rls_user()  # the db fixture wraps the test in an atomic block
    assert "atomic block" in caplog.text
