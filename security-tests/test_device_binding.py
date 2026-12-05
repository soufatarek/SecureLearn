"""Device binding (D33): the same cookies and bearer from another browser family end the session."""

from __future__ import annotations

FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"


def test_session_drift_revokes_session(fresh, tag):
    victim = fresh("student_third", "drift-victim")
    tag(victim)
    assert victim.get("auth/me/").status_code == 200
    thief = victim.clone("drift-thief", user_agent=FIREFOX)
    resp = thief.get("auth/me/")
    assert resp.status_code == 401 and resp.json()["error"]["code"] == "session_drift", resp.text[:200]
    # the original client is logged out as well
    assert victim.get("auth/me/").status_code == 401
