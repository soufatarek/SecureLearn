# DAST run summary 2026-12-05

* Commit: `233a5b2` (working tree may hold uncommitted WP6 files)
* Target: isolated Compose project `securelearn-loadtest` (settings `config.settings.demo`), reached as `https://nginx:8443` with Host/Origin `https://localhost:8443`
* Access-token TTL: pytest run 600 s; ZAP run 3600 s (D41: `DEMO_JWT_ACCESS_TTL_SECONDS=3600`, test environment only, so one active scan stays authenticated; production caps it at 900 s)
* ZAP image: `ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af`

## pytest (21 of 21 passed)

| Test | Result |
|---|---|
| `test_dast02_idor::test_owner_reads_own_records` | PASS |
| `test_dast02_idor::test_other_student_cannot_replay[student_other]` | PASS |
| `test_dast02_idor::test_other_student_cannot_replay[student_third]` | PASS |
| `test_dast02_idor::test_other_department_instructor_gets_404` | PASS |
| `test_dast02_idor::test_hod_positive_control` | PASS |
| `test_dast03_cookies_csrf::test_cookie_audit` | PASS |
| `test_dast03_cookies_csrf::test_security_headers_on_spa` | PASS |
| `test_dast03_cookies_csrf::test_security_headers_on_api` | PASS |
| `test_dast03_cookies_csrf::test_csrf_and_origin` | PASS |
| `test_dast04_jwt::test_real_token_works` | PASS |
| `test_dast04_jwt::test_alg_none` | PASS |
| `test_dast04_jwt::test_hs256_key_confusion` | PASS |
| `test_dast04_jwt::test_rs256_with_fresh_key` | PASS |
| `test_dast04_jwt::test_edited_sub_breaks_signature` | PASS |
| `test_dast04_jwt::test_extra_jku_header` | PASS |
| `test_dast04_jwt::test_refresh_replay_revokes_family` | PASS |
| `test_device_binding::test_session_drift_revokes_session` | PASS |
| `test_session_fixation::test_planted_cookie_is_replaced_at_login` | PASS |
| `test_session_fixation::test_session_id_changes_between_password_and_mfa_step` | PASS |
| `test_session_replay_logout::test_replay_after_logout` | PASS |
| `test_func01_bruteforce::test_wrong_passwords_back_off_and_correct_one_is_refused` | PASS |

## ZAP active scan alert counts by risk

| Risk | Alerts |
|---|---|
| High | 1 |
| Medium | 1 |
| Low | 0 |
| Informational | 3 |

| Risk | Alert | Plugin | Instances |
|---|---|---|---|
| High | Spring4Shell | 40045 | 5 |
| Medium | Content Security Policy (CSP) Header Not Set | 10038 | 1 |
| Informational | Re-examine Cache-control Directives | 10015 | 5 |
| Informational | Session Management Response Identified | 10112 | 152 |
| Informational | User Agent Fuzzer | 10104 | 3 |

Triage of every alert: see `ZAP-TRIAGE.md` in this directory.

## Evidence files

* `cookie-audit.json` (1769 bytes)
* `http-transcript.jsonl` (248135 bytes)
* `pytest-junit.xml` (2268 bytes)
* `pytest-report.txt` (111 bytes)
* `zap/zap-console.log` (3627 bytes)
* `zap/zap-report.html` (213668 bytes)
* `zap/zap-report.json` (75825 bytes)

## Secret scan

Grep of this directory for the access token, session and refresh cookies, CSRF token, demo password, TOTP seed and any JWT-shaped string: clean.
