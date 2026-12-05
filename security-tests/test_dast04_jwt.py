"""DAST-04: JWT forgery and refresh-token replay, against /auth/me/ with the victim's cookies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pathlib

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def split(token: str):
    header, payload, signature = token.split(".")
    return json.loads(unb64(header)), json.loads(unb64(payload)), signature


def signing_input(header: dict, payload: dict) -> str:
    return (f"{b64(json.dumps(header, separators=(',', ':')).encode())}."
            f"{b64(json.dumps(payload, separators=(',', ':')).encode())}")


def assemble(header: dict, payload: dict, signature: str = "") -> str:
    return f"{signing_input(header, payload)}.{signature}"


def hs256(header: dict, payload: dict, key: bytes) -> str:
    body = signing_input(header, payload)
    return f"{body}.{b64(hmac.new(key, body.encode(), hashlib.sha256).digest())}"


def hmac_secret_candidates(real_token: str) -> list[tuple[str, bytes]]:
    """What an attacker would try as the HMAC secret. The public key is public: the runner exports it
    (SL_JWT_PUBLIC_PEM_FILE). Without the file only a stand-in is used, and the test id says so."""
    path = os.environ.get("SL_JWT_PUBLIC_PEM_FILE")
    if path and pathlib.Path(path).is_file():
        pem = pathlib.Path(path).read_bytes()
        key = serialization.load_pem_public_key(pem)
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return [("public PEM bytes", pem), ("public raw 32 bytes", raw), ("public JWK x (base64url)", b64(raw).encode())]
    return [("stand-in (no public key supplied)", hashlib.sha256(real_token.encode()).digest())]


@pytest.fixture(scope="module")
def victim(sessions):
    return sessions("student")


def test_real_token_works(victim, tag):
    tag(victim)
    assert victim.get("auth/me/").status_code == 200


def test_alg_none(victim, tag):
    tag(victim)
    header, payload, _ = split(victim.access_token)
    for alg in ("none", "None", "NONE"):
        forged = assemble({**header, "alg": alg}, payload, "")
        assert victim.get("auth/me/", bearer=forged).status_code == 401, alg


def test_hs256_key_confusion(victim, tag):
    tag(victim)
    header, payload, _ = split(victim.access_token)
    for name, key in hmac_secret_candidates(victim.access_token):
        forged = hs256({**header, "alg": "HS256"}, payload, key)
        assert victim.get("auth/me/", bearer=forged).status_code == 401, name


def test_rs256_with_fresh_key(victim, tag):
    tag(victim)
    header, payload, _ = split(victim.access_token)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = pyjwt.encode(payload, key, algorithm="RS256", headers={"typ": header["typ"], "kid": header["kid"]})
    assert victim.get("auth/me/", bearer=forged).status_code == 401


def test_edited_sub_breaks_signature(victim, sessions, tag):
    tag(victim)
    header, payload, signature = split(victim.access_token)
    payload = {**payload, "sub": sessions("student_other").user_id}
    assert victim.get("auth/me/", bearer=assemble(header, payload, signature)).status_code == 401


def test_extra_jku_header(victim, tag):
    tag(victim)
    header, payload, signature = split(victim.access_token)
    forged = assemble({**header, "jku": "https://evil.example/jwks.json"}, payload, signature)
    assert victim.get("auth/me/", bearer=forged).status_code == 401


def test_refresh_replay_revokes_family(fresh, tag):
    client = fresh("student_third", "refresh-victim")
    tag(client)
    oldest = client.cookie("__Host-refresh_token")
    assert oldest
    first = client.post("auth/refresh/")
    assert first.status_code == 200, first.text[:200]
    client.access_token = first.json()["access_token"]
    client.csrf_token = None
    second = client.post("auth/refresh/")
    assert second.status_code == 200, second.text[:200]
    client.access_token = second.json()["access_token"]
    newest_refresh, newest_access = client.cookie("__Host-refresh_token"), client.access_token
    assert newest_refresh and newest_refresh != oldest
    # the oldest cookie is two rotations old, so this is reuse, not a benign lost-response retry (D32 grace window)
    client.set_cookie("__Host-refresh_token", oldest)
    replay = client.post("auth/refresh/", bearer=None)
    assert replay.status_code == 401 and replay.json()["error"]["code"] == "refresh_reuse", replay.text[:200]
    # the whole family is dead: the newest refresh cookie and the newest access token are refused too
    client.set_cookie("__Host-refresh_token", newest_refresh)
    again = client.post("auth/refresh/", bearer=None)
    assert again.status_code == 401, again.text[:200]
    assert client.get("auth/me/", bearer=newest_access).status_code == 401
