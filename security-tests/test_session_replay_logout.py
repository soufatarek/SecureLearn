"""Cookies and tokens captured before logout are useless afterwards."""

from __future__ import annotations


def test_replay_after_logout(fresh, tag):
    victim = fresh("student_third", "logout-victim")
    tag(victim)
    thief = victim.clone("logout-thief")
    assert thief.get("auth/me/").status_code == 200  # the capture works before logout
    out = victim.post("auth/logout/", bearer=None)
    assert out.status_code == 204, out.text[:200]
    assert thief.get("auth/me/").status_code == 401
    refresh = thief.post("auth/refresh/", bearer=None)
    assert refresh.status_code == 401, refresh.text[:200]
    assert victim.get("auth/me/").status_code == 401
