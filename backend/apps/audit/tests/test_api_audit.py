import pytest
from django.urls import reverse

from apps.audit.models import AuditLog
from apps.audit.services import Outcome, record

pytestmark = pytest.mark.django_db


def seed(world):
    record("auth.login", actor=world.student, outcome=Outcome.DENIED)
    record("grade.publish", actor=world.instructor_cs, object_type="grade", object_id="g1")


def test_anonymous_401(api_client):
    assert api_client.get(reverse("audit:logs")).status_code == 401


@pytest.mark.parametrize("who", ["student", "instructor_cs", "hod_cs", "registrar"])
def test_non_auditors_denied(world, client_for, who):
    client = client_for(getattr(world, who))
    assert client.get(reverse("audit:logs")).status_code == 403
    assert client.get(reverse("audit:security-events")).status_code == 403
    assert client.post(reverse("audit:verify")).status_code == 403


def test_auditor_lists_filters_and_is_logged(world, client_for):
    seed(world)
    client = client_for(world.auditor)
    res = client.get(reverse("audit:logs"), {"action": "grade."})
    assert res.status_code == 200
    assert [r["action"] for r in res.data["results"]] == ["grade.publish"]
    assert set(res.data["results"][0]) >= {"id", "ts", "actor_id", "action", "outcome", "hash"}
    res = client.get(reverse("audit:logs"), {"outcome": "DENIED", "actor": str(world.student.pk)})
    assert res.data["count"] >= 1 and all(r["outcome"] == "DENIED" for r in res.data["results"])
    assert AuditLog.objects.filter(action="audit.search", actor=world.auditor).count() == 2
    assert client.get(reverse("audit:logs"), {"outcome": "BAD"}).status_code == 400
    assert client.get(reverse("audit:logs"), {"from": "garbage"}).status_code == 400


def test_security_events_filter(world, client_for):
    seed(world)
    res = client_for(world.auditor).get(reverse("audit:security-events"))
    actions = {r["action"] for r in res.data["results"]}
    assert "auth.login" in actions and "grade.publish" not in actions


def test_sysadmin_may_view(world, client_for):
    assert client_for(world.sysadmin).get(reverse("audit:logs")).status_code == 200


def test_auditor_cannot_modify(world, client_for):
    seed(world)
    before = list(AuditLog.objects.order_by("id").values_list("id", "hash"))
    client = client_for(world.auditor)
    row = AuditLog.objects.first()
    for method in ("post", "put", "patch", "delete"):
        assert getattr(client, method)(reverse("audit:logs"), {}).status_code in (403, 405)
    assert client.delete(reverse("audit:logs") + f"{row.pk}/").status_code == 404
    after = list(AuditLog.objects.filter(id__in=[b[0] for b in before]).order_by("id").values_list("id", "hash"))
    assert after == before  # existing rows untouched


def test_verify_chain_ok_and_audited(world, client_for):
    seed(world)
    res = client_for(world.auditor).post(reverse("audit:verify"))
    assert res.status_code == 200 and res.data["ok"] is True and res.data["rows_checked"] >= 2
    assert AuditLog.objects.filter(action="audit.verify", actor=world.auditor).exists()
    assert client_for(world.sysadmin).post(reverse("audit:verify")).status_code == 403  # lacks audit.verify
