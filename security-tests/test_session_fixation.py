"""Session fixation: the session identifier changes at every authentication step."""

from __future__ import annotations

import secrets

from lib.client import _pace, next_totp, totp_secret

SESSION = "__Host-sl_session"


def test_planted_cookie_is_replaced_at_login(make_client, cfg, tag):
    attacker_value = secrets.token_urlsafe(24)
    client = make_client("fixation-victim")
    tag(client)
    client.fetch_csrf()
    client.set_cookie(SESSION, attacker_value)
    resp = client.post("auth/login/", json={"email": cfg.email("student_third"), "password": cfg.password})
    assert resp.status_code == 200, resp.text[:200]
    after = client.cookie(SESSION)
    assert after and after != attacker_value
    client.access_token = resp.json()["access_token"]
    # the attacker presents the planted value together with the victim's real bearer: refused
    attacker = client.clone("fixation-attacker")
    attacker.set_cookie(SESSION, attacker_value)
    assert attacker.get("auth/me/").status_code == 401
    assert client.get("auth/me/").status_code == 200
    client.csrf_token = None
    client.post("auth/logout/", bearer=None)


def test_session_id_changes_between_password_and_mfa_step(make_client, cfg, tag):
    email = cfg.email("instructor_math")
    client = make_client("fixation-mfa")
    tag(client)
    client.ev.register(cfg.password)
    client.fetch_csrf()
    _pace()
    first = client.post("auth/login/", json={"email": email, "password": cfg.password})
    assert first.status_code == 200 and first.json()["mfa_required"] is True
    s1 = client.cookie(SESSION)
    client.csrf_token = None
    _pace()
    code = next_totp(totp_secret(cfg.totp_seed, email))
    client.ev.register(code)
    second = client.post("auth/login/mfa/totp/", json={"code": code})
    assert second.status_code == 200, second.text[:200]
    s2 = client.cookie(SESSION)
    assert s1 and s2 and s1 != s2
    client.access_token = second.json()["access_token"]
    stale = client.clone("fixation-attacker")
    stale.set_cookie(SESSION, s1)
    assert stale.get("auth/me/").status_code == 401  # the pre-MFA identifier is dead
    assert client.get("auth/me/").status_code == 200
    client.csrf_token = None
    client.post("auth/logout/", bearer=None)
