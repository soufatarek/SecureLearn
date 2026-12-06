"""Own sessions (list/end), profile, and cross-user isolation."""

import uuid

import pytest
from django.utils import timezone

from apps.accounts.models import UserProfile, UserSession
from apps.audit.models import AuditLog

from .test_api_helpers import API, clear_state, make_user  # noqa: F401

pytestmark = pytest.mark.django_db


def test_list_sessions_shows_only_own_active_with_current_flag(client_for):
    alice, bob = make_user(), make_user("bob@example.org")
    a1, a2, b1 = client_for(alice), client_for(alice), client_for(bob)
    revoked = UserSession.objects.filter(user=alice).first()
    extra = UserSession.objects.create(user=alice, session_key_hash="f" * 64, expires_at=timezone.now(),
                                       revoked_at=timezone.now())
    res = a1.get(API + "sessions/")
    assert res.status_code == 200
    rows = res.json()
    assert len(rows) == 2 and sum(r["current"] for r in rows) == 1
    assert all(set(r) == {"id", "ip", "ua_family", "created_at", "last_refreshed_at", "expires_at", "current"} for r in rows)
    ids = {r["id"] for r in rows}
    assert str(extra.pk) not in ids
    assert not ids & {str(s.pk) for s in UserSession.objects.filter(user=bob)}
    assert "session_key_hash" not in res.content.decode() and "device_hash" not in res.content.decode()
    assert revoked and b1 and a2


def test_end_other_session_and_foreign_session_is_404(client_for):
    alice, bob = make_user(), make_user("bob@example.org")
    a1, a2, b1 = client_for(alice), client_for(alice), client_for(bob)
    target = [s for s in a1.get(API + "sessions/").json() if not s["current"]][0]
    assert a1.delete(f"{API}sessions/{target['id']}/").status_code == 204
    assert a2.get(API + "me/").status_code == 401
    assert a1.get(API + "me/").status_code == 200
    bob_row = UserSession.objects.get(user=bob)
    assert a1.delete(f"{API}sessions/{bob_row.pk}/").status_code == 404  # no existence oracle
    assert b1.get(API + "me/").status_code == 200
    assert a1.delete(f"{API}sessions/{uuid.uuid4()}/").status_code == 404
    assert a1.delete(f"{API}sessions/{target['id']}/").status_code == 404  # already ended
    assert AuditLog.objects.filter(action="auth.session.revoke", actor_id=alice.pk).exists()


def test_end_current_session_logs_out(client_for):
    alice = make_user()
    client = client_for(alice)
    current = [s for s in client.get(API + "sessions/").json() if s["current"]][0]
    assert client.delete(f"{API}sessions/{current['id']}/").status_code == 204
    assert client.get(API + "me/").status_code == 401


def test_revoke_others(client_for):
    alice = make_user()
    a1, a2, a3 = client_for(alice), client_for(alice), client_for(alice)
    res = a1.post(API + "sessions/revoke-others/", {}, format="json")
    assert res.status_code == 200 and res.json() == {"revoked": 2}
    assert a2.get(API + "me/").status_code == 401 and a3.get(API + "me/").status_code == 401
    assert a1.get(API + "me/").status_code == 200


def test_session_endpoints_require_csrf(client_for):
    alice = make_user()
    client = client_for(alice, enforce_csrf=True)
    assert client.post(API + "sessions/revoke-others/", {}, format="json").status_code == 403
    assert client.post(API + "logout/", {}, format="json").status_code == 403


def test_profile_masks_national_id_and_limits_edits(client_for):
    alice = make_user()
    UserProfile.objects.create(user=alice, national_id="AB123456789", phone="0123", address="1 Road",
                               date_of_birth="2000-01-02")
    client = client_for(alice)
    body = client.get(API + "me/profile/").json()
    assert body["national_id"] == "*******6789"
    assert "AB12" not in str(body)
    assert body["date_of_birth"] == "2000-01-02" and body["phone"] == "0123"
    res = client.patch(API + "me/profile/", {"phone": "0999", "address": "2 Lane"}, format="json")
    assert res.status_code == 200 and res.json()["phone"] == "0999"
    assert UserProfile.objects.get(user=alice).address == "2 Lane"
    for forbidden in ({"national_id": "X"}, {"date_of_birth": "1999-01-01"}, {"user": "someone"}):
        assert client.patch(API + "me/profile/", forbidden, format="json").status_code == 400
    assert str(UserProfile.objects.get(user=alice).national_id) == "AB123456789"
    assert client.patch(API + "me/profile/", {"phone": "9" * 40}, format="json").status_code == 400
    assert AuditLog.objects.filter(action="profile.update").exists()


def test_profile_without_row_and_creation_on_patch(client_for):
    alice = make_user()
    client = client_for(alice)
    assert client.get(API + "me/profile/").json()["national_id"] == ""
    assert client.patch(API + "me/profile/", {"phone": "01"}, format="json").status_code == 200
    assert UserProfile.objects.filter(user=alice).exists()


def test_me_contains_roles_and_permissions(client_for, world):
    body = client_for(world.student).get(API + "me/").json()
    assert body["roles"][0]["role"] == "STUDENT"
    assert "grade.view_own" in body["permissions"]
    assert body["email"] == world.student.email
