import pytest
from django.conf import settings

from apps.audit.tasks import anchor_audit_chain
from config.celery import app

pytestmark = pytest.mark.django_db


def test_anchor_task_runs_and_returns_anchor():
    anchor = anchor_audit_chain.delay().get()
    assert {"last_id", "last_hash", "rows", "ts", "signature"} <= set(anchor)


def test_beat_schedule_references_registered_task():
    names = {e["task"] for e in settings.CELERY_BEAT_SCHEDULE.values()}
    assert "audit.anchor_audit_chain" in names
    app.loader.import_default_modules()
    assert names <= set(app.tasks)
