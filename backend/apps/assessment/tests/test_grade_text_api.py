"""API behaviour is unchanged by the encryption of grade free text (M07-02, D43)."""

import pytest

from apps.assessment.tests.test_api_assessment import full_publish, url

pytestmark = pytest.mark.django_db


def test_appeal_reason_and_note_round_trip(world, client_for):
    gid = full_publish(world, client_for)
    student, hod = client_for(world.student), client_for(world.hod_cs)
    created = student.post(url("grade-requests/"), {"grade_id": gid, "kind": "APPEAL", "reason": "Marking error"})
    assert created.status_code == 201, created.content
    row = student.get(url("grade-requests/")).json()["results"][0]
    assert row["reason"] == "Marking error"
    assert row["decision_note"] == ""  # a string, never null
    decided = hod.post(url(f"grade-requests/{row['id']}/decide/"),
                       {"decision": "APPROVED", "note": "Re-marked", "final_score": "75"})
    assert decided.status_code == 200, decided.content
    row = student.get(url("grade-requests/")).json()["results"][0]
    assert row["reason"] == "Marking error" and row["decision_note"] == "Re-marked"
    history = hod.get(url(f"grades/{gid}/history/")).json()
    items = history["results"] if isinstance(history, dict) else history
    assert any(item["reason"] == "Marking error / Re-marked" for item in items)
