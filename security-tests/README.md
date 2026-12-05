# DAST scripts (WP6)

Black-box tests and an authenticated OWASP ZAP active scan against a running SecureLearn stack. Everything runs
against the **isolated load-test Compose project** (`securelearn-loadtest`, `deploy/compose/loadtest.yml`), never the live
stack. `run_dast.sh` refuses any other project name.

| SRS / RTM | File | What it proves |
|---|---|---|
| DAST-02 | `test_dast02_idor.py` | Student A uploads a PDF and has a grade; another student, a student of the same offering, and an instructor of another department cannot read the file, download it, read the transcript or PATCH the grade (404/403, no victim data in the body). The head of the owning department can read the receipt (positive control). |
| DAST-03 | `test_dast03_cookies_csrf.py` | Raw `Set-Cookie` audit of the session, refresh and CSRF cookies (`__Host-`, Secure, HttpOnly, SameSite=Strict, Path=/, no Domain) written to `cookie-audit.json`; security headers on `/` and on an API response; CSRF refused without token, with a foreign Origin and with `Origin: null`, accepted with both. |
| DAST-04 | `test_dast04_jwt.py` | `alg:none`, HS256 signed with the public key (PEM, raw and JWK forms), RS256 with a fresh key, edited `sub`, extra `jku` header: all 401. Refresh replay: a refresh cookie two rotations old gives `401 refresh_reuse`, after which the newest refresh cookie and access token are refused too. |
| Fixation | `test_session_fixation.py` | A planted `__Host-sl_session` is replaced at login; the session identifier changes between the password and the TOTP step and the old one is dead. |
| Replay | `test_session_replay_logout.py` | Cookies, bearer and refresh cookie captured before logout are refused afterwards. |
| Device binding | `test_device_binding.py` | The same cookies and bearer from another browser family give `401 session_drift` and also end the original session. |
| FUNC-01 | `test_func01_bruteforce.py` | Five wrong passwords for `dast_lockout` show back-off (429 + `Retry-After`); the correct password is refused while it is pending; an unknown e-mail ends in the same refusal (no enumeration). Runs last. The account unlocks when the counters expire (15 min window) or at once with `manage.py recover_account`. |

## Prerequisites

* The load-test project is up and seeded (`loadtest/README.md`; seed with `--allow-non-debug --totp`, keeping
  `DEMO_PASSWORD` and `DEMO_TOTP_SEED`).
* `deploy/loadtest/nginx.loadtest.conf` exists (`run_dast.sh` generates it; the `sed` line is in `loadtest/README.md`).
* Docker (the runner uses `python:3.12-slim`, the pinned ZAP image by digest and `curlimages/curl`).

## Configuration

| Variable | Meaning |
|---|---|
| `SL_BASE_URL` | Default `https://localhost:8443`. `run_dast.sh` uses `https://nginx:8443` from a container on the project's edge network. |
| `SL_VERIFY_TLS` | Default `false` for the self-signed certificate; allowed for local targets only, any other target requires `true`. |
| `SL_PASSWORD` | The seed's `DEMO_PASSWORD`. |
| `SL_TOTP_SEED` | The seed's `DEMO_TOTP_SEED`; each account's TOTP secret is derived exactly as `seed_demo` does. |
| `SL_ORIGIN`, `SL_HOST_HEADER` | Origin and Host the Django allow-lists accept (`https://localhost:8443`, `localhost:8443`) when the base URL differs. Default: Origin = base URL, no Host override. |
| `SL_AUTH_RATE_PER_MIN` | Spacing for every call under `/api/v1/auth/` except refresh. Default 8 (fits the production nginx zone, 10 r/min, burst 5, so a full run takes about 15 minutes). `run_dast.sh` uses 240 because the load-test overlay's nginx zone is 600 r/min. |
| `SL_JWT_PUBLIC_PEM_FILE` | Public key (PEM) the key-confusion test uses as the HMAC secret. `run_dast.sh` exports it from the running backend. Without it only a stand-in secret is tried. |
| `SL_EVIDENCE_DIR` | Where `http-transcript.jsonl` and `cookie-audit.json` go (default `./evidence-out`). |

Login pacing: at most 8 logins (password or MFA step) per minute per process, because the DRF `auth` scope is 10 per
minute per address. Each TOTP time step is used once per account (the server rejects replays), so the client picks an
unused step and waits for the next one if none is left.

## Run

```sh
export SL_PASSWORD="$DEMO_PASSWORD" SL_TOTP_SEED="$DEMO_TOTP_SEED"
sh security-tests/run_dast.sh          # evidence in docs/evidence/dast/<UTC date>/
```

Only the pytest part, from the host or any container that reaches the stack:
`pip install -r security-tests/requirements.txt && cd security-tests && python -m pytest -q -p no:randomly`.

`run_dast.sh` (1) checks health, (2) runs pytest on the default stack (600 s access-token TTL), (3) recreates backend and
worker with `deploy/compose/dast.yml` (`DEMO_JWT_ACCESS_TTL_SECONDS=3600`, D41, test environment only), signs in as
`instructor_cs` with `zap/get_auth.py`, and runs ZAP with `zap/af-plan.yaml`, (4) copies the reports, (5) restores the
default stack, (6) redacts every secret value from the evidence, greps it for the tokens, cookies, password and TOTP seed
used in the run, and writes `SUMMARY.md`.

## Evidence

Transcripts replace every token, cookie value, password and TOTP code by `[redacted:sha256[:12]]`. The ZAP triage is kept
by hand next to the generated summary (`ZAP-TRIAGE.md`).

Known differences from the plan in `docs/SRS_CONFORMANCE_SPEC.md`:

* The scan runs on the load-test project's edge network (`securelearn-loadtest_edge`), not `securelearn_edge`, so it cannot touch the live stack.
* ClamAV is not part of that project, so the uploaded PDF stays `PENDING` and the head of department's download answers the
  designed fail-closed `409`; the receipt read is the positive control. With a ClamAV service the same test asserts 200.
* The API's CSP is `default-src 'none'` (stricter than the SPA's `'self'`); the header test asserts that on `/api/` and the SPA values on `/`.
