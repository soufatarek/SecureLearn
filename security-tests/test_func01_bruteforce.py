"""FUNC-01: brute force against one account. Runs last: it locks dast_lockout.

The limiter (D30) answers failures with exponential back-off (429 + Retry-After) and the counters expire after the
15 minute window (LOGIN_LOCKOUT_WINDOW_SECONDS); ``manage.py recover_account`` unlocks an account at once. The
sixth attempt below uses the CORRECT password and must still be refused while the back-off is pending. No other test
uses dast_lockout.
"""

from __future__ import annotations

import uuid

from lib.client import _pace, quiet_period

OK_CODES = {"invalid_credentials", "captcha_required", "rate_limited", "locked"}


def attempt(client, email, password):
    client.csrf_token = None
    _pace()  # DRF "auth" scope: 10 per minute per address
    resp = client.post("auth/login/", json={"email": email, "password": password}, bearer=None)
    try:
        code = (resp.json().get("error") or {}).get("code")
    except ValueError:
        code = None
    return resp, code


def test_wrong_passwords_back_off_and_correct_one_is_refused(make_client, cfg, tag):
    victim = cfg.email("dast_lockout")
    unknown = f"nobody-{uuid.uuid4().hex[:8]}@{cfg.domain}"
    results = {}
    for label, email in (("known", victim), ("unknown", unknown)):
        client = make_client(f"bruteforce-{label}")
        tag(client)
        quiet_period()  # each account gets the same burst: five wrong guesses, then one more attempt
        seq, retry_after = [], []
        for i in range(5):
            resp, code = attempt(client, email, f"wrong-password-{i}-{uuid.uuid4().hex[:6]}")
            assert resp.status_code in (400, 401, 429), (label, i, resp.status_code)
            assert code in OK_CODES, (label, i, code)
            seq.append((resp.status_code, code))
            retry_after.append(int(resp.headers.get("Retry-After", 0)))
        final, code = attempt(client, email, cfg.password if label == "known" else "Another-Wrong-Pass-9!")
        assert final.status_code in (429, 400), (label, final.status_code, final.text[:200])
        assert code in OK_CODES and "access_token" not in final.text
        if final.status_code == 429:
            assert int(final.headers["Retry-After"]) > 0
        seq.append((final.status_code, code))
        results[label] = {"sequence": seq, "retry_after": retry_after}
    known, other = results["known"], results["unknown"]
    # Back-off (D30): two failures are answered normally, then the third attempt inside the back-off window is a
    # 429 with Retry-After, for the real account and for the unknown e-mail alike.
    for label, result in results.items():
        assert result["sequence"][:2] == [(400, "invalid_credentials")] * 2, (label, result)
        assert result["sequence"][2] == (429, "rate_limited"), (label, result)
        assert result["retry_after"][2] > 0, (label, result)
    # No account enumeration: the real account and the unknown e-mail are indistinguishable (timing of later
    # attempts against the back-off window may shift individual answers, so the first three are compared exactly).
    assert known["sequence"][:3] == other["sequence"][:3], results
    assert abs(known["retry_after"][2] - other["retry_after"][2]) <= 2, results
