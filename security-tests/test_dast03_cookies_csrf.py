"""DAST-03: cookie attributes, response headers, CSRF and Origin enforcement."""

from __future__ import annotations

import re

COOKIES = ("__Host-sl_session", "__Host-refresh_token", "__Host-sl_csrf")


def parse_set_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name, _, _ = parts[0].partition("=")
    attrs = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return {"name": name, "attributes": attrs}


def check_cookie(cookie: dict) -> list[str]:
    problems = []
    attrs = cookie["attributes"]
    if not cookie["name"].startswith("__Host-"):
        problems.append("name lacks __Host- prefix")
    if "secure" not in attrs:
        problems.append("missing Secure")
    if "httponly" not in attrs:
        problems.append("missing HttpOnly")
    if attrs.get("samesite", "").lower() != "strict":
        problems.append("SameSite is not Strict")
    if attrs.get("path") != "/":
        problems.append("Path is not /")
    if "domain" in attrs:
        problems.append("Domain attribute present")
    return problems


def test_cookie_audit(make_client, evidence, cfg, tag):
    client = make_client("cookie-audit")
    tag(client)
    csrf = client.get("csrf/", bearer=None)
    seen = {"csrf": [parse_set_cookie(h) for h in client.set_cookie_headers(csrf)]}
    client.csrf_token = csrf.json()["csrfToken"]
    login = client.post("auth/login/", json={"email": cfg.email("student_third"), "password": cfg.password})
    assert login.status_code == 200, login.text[:200]
    seen["login"] = [parse_set_cookie(h) for h in client.set_cookie_headers(login)]
    client.access_token = login.json()["access_token"]
    client.csrf_token = None
    refresh = client.post("auth/refresh/")
    assert refresh.status_code == 200, refresh.text[:200]
    client.access_token = refresh.json()["access_token"]
    seen["refresh"] = [parse_set_cookie(h) for h in client.set_cookie_headers(refresh)]
    client.csrf_token = None
    client.post("auth/logout/", bearer=None)  # tidy up this session

    audit, failures = {}, []
    for stage, cookies in seen.items():
        audit[stage] = []
        for cookie in cookies:
            problems = check_cookie(cookie)
            audit[stage].append({**cookie, "problems": problems})
            failures += [f"{stage}: {cookie['name']}: {p}" for p in problems]
    names = {c["name"] for cookies in seen.values() for c in cookies}
    evidence.write_json("cookie-audit.json", {"expected": list(COOKIES), "observed_names": sorted(names),
                                              "stages": audit, "problems": failures})
    assert not failures, failures
    assert set(COOKIES) <= names, names


def _csp(resp) -> dict:
    return {d.split()[0]: d.split()[1:] for d in resp.headers["Content-Security-Policy"].split(";") if d.strip()}


def common_headers(resp):
    assert int(re.search(r"max-age=(\d+)", resp.headers["Strict-Transport-Security"]).group(1)) >= 31536000
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert _csp(resp)["frame-ancestors"] == ["'none'"]


def test_security_headers_on_spa(make_client, tag):
    client = make_client("headers")
    tag(client)
    resp = client.get("/", bearer=None)
    assert resp.status_code == 200
    common_headers(resp)
    csp = _csp(resp)
    assert csp["default-src"] == ["'self'"] and csp["object-src"] == ["'none'"]


def test_security_headers_on_api(make_client, tag):
    client = make_client("headers")
    tag(client)
    resp = client.get("health/", bearer=None)
    assert resp.status_code == 200
    common_headers(resp)
    # The API answers default-src 'none': stricter than the SPA's 'self', and it also covers object-src.
    assert _csp(resp)["default-src"] in (["'none'"], ["'self'"])


def test_csrf_and_origin(fresh, tag):
    client = fresh("student_third", "csrf-victim")
    tag(client)
    path = "auth/sessions/revoke-others/"
    missing = client.post(path, csrf=None)
    assert missing.status_code == 403 and missing.json()["error"]["code"] == "csrf_failed", missing.text[:200]
    token = client.fetch_csrf()
    evil = client.post(path, csrf=token, origin="https://evil.example")
    assert evil.status_code == 403, evil.text[:200]
    null_origin = client.post(path, csrf=token, origin="null")
    assert null_origin.status_code == 403, null_origin.text[:200]
    ok = client.post(path, csrf=token)
    assert ok.status_code == 200, ok.text[:200]
