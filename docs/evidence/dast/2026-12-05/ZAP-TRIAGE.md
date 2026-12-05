# ZAP active scan triage, 2026-12-05

Scan: authenticated as `instructor_cs` (password + TOTP), Automation Framework plan `security-tests/zap/af-plan.yaml`,
ZAP 2.17.0 (image pinned by digest), target the isolated load-test project, 152 URLs imported from `docs/api/openapi.yaml`
(path parameters given UUID examples by `security-tests/zap/prepare_openapi.py`), default active-scan policy, active scan
14 min 51 s (limit 60 min). Reports: `zap/zap-report.html`, `zap/zap-report.json`. Request statistics from the nginx access log:
`zap/zap-request-stats.txt` (51,329 requests; 702 x 200, 219 x 201, 10,268 x 403, 30,092 x 404, 186 x 429).

Result: **0 true-positive findings. No High alert is real.** One High (false positive), one Medium (accepted, nginx error page),
three Informational.

| # | Alert (plugin) | Risk | Instances | Verdict | Reason and action |
|---|---|---|---|---|---|
| 1 | Spring4Shell (40045) | High | 5 (`GET /api/v1/auth/login`, `.../login/mfa/recovery/`, `.../login/mfa/totp/`, `.../login/mfa/webauthn/verify/`, `.../me/profile/` with `?class.module.classLoader.DefaultAssertionStatus=nonsense`) | **False positive** | The rule flags any `400 Bad Request` to that parameter. The application is Django on Gunicorn: no JVM, no Spring. The 400 comes from the strict query-parameter allowlist (D31, `apps/core/middleware.py`), which rejects every undeclared query parameter with `validation_error`, whatever its name. The rule's control request (a harmless parameter) is rejected in exactly the same way, which is why the rule cannot tell the two apart. No fix needed; if the alert becomes noisy in CI add rule 40045 to the ZAP ignore list for this API. |
| 2 | Content Security Policy (CSP) Header Not Set (10038) | Medium | 1 (`PATCH /api/v1/auth/me/profile/`) | **Accepted** (real observation, negligible risk) | The nginx error log shows the response is nginx's own `429 Too Many Requests` page (`limit_req` zone `auth`, 600 r/min in the load-test overlay, 10 r/min in production), which Django never touches, so it carries the nginx security headers but not Django's `Content-Security-Policy`. Every response produced by the application carries `default-src 'none'; frame-ancestors 'none'` (`test_security_headers_on_api`, `http-transcript.jsonl`). The page is static, reflects no input and is only returned to API clients. Optional hardening (not done, `deploy/nginx` is frozen for WP6): `error_page 413 429 = @json_error` returning JSON, or `add_header Content-Security-Policy "default-src 'none'; frame-ancestors 'none'" always;` on the `/api/` locations. |
| 3 | Re-examine Cache-control Directives (10015) | Informational | 5 (`/academics/offerings/<id>/enrolments/`, `.../instructors/`, `/auth/me/`, `/auth/me/profile/`, `/csrf/`) | **Accept** | The header is `Cache-Control: no-store` (what we want for authenticated JSON). The rule only asks for a review. |
| 4 | Session Management Response Identified (10112) | Informational | 152 | **Accept** | ZAP records that `Set-Cookie: __Host-sl_session` is sent on authenticated responses (`SESSION_SAVE_EVERY_REQUEST` slides the 15 minute idle window). The cookie audit (`cookie-audit.json`) shows `__Host-`, Secure, HttpOnly, SameSite=Strict, Path=/, no Domain. |
| 5 | User Agent Fuzzer (10104) | Informational | 3 (`GET /audit/security-events/`, `GET /records/my/progress/`, `GET /records/transcripts/<id>/`) | **Accept** | The rule reports that the response differed when ZAP sent another User-Agent. Every request in the access log carries `SecureLearn-DAST/1.0` (the replacer rule pins it, so the scan session never changed browser family and never hit device binding); the differences are body or timing differences between two requests (a changed `request_id`, timestamps), not an authorisation difference. A real browser-family change is answered `401 session_drift` and ends the session (D33): `test_device_binding.py`. |

## Coverage limits (read with the result)

* **Router-level 404s dominate** (30,092 of 51,329). The importer cannot know real resource ids, so detail routes (`/<resource>/<uuid>/`)
  were requested with an id no row has. They still ran through authentication, CSRF, permission and scoping code (the examples are
  well-formed UUIDs), but the responses are 404 by design. Authorisation on real objects is covered by the pytest IDOR suite (`test_dast02_idor.py`) and the backend unit tests, not by ZAP.
* **403s** (10,268) are refusals (permission or CSRF) of mutating or other-role routes for the one scanned role (an instructor). Only that role was scanned; the split by cause was not analysed.
* **Excluded by plan** (rotation or revocation would end the scan): `/auth/logout/`, `/auth/refresh/`, `/auth/sessions/*`, `/auth/password/*`, `/auth/mfa/*`. These are covered by `test_dast04_jwt.py`, `test_session_replay_logout.py`, `test_device_binding.py`.
* **Rate limits kept on**: the DRF `auth`, `upload`, `refresh`, `export` and `verify` scopes and the nginx zones stayed active (186 x 429). Only the DRF `anon` and `user` rates were lifted for the scan (`deploy/compose/dast.yml`), because 1,000 requests a minute from one session would otherwise turn most of the scan into 429s.
* **Test environment**: access-token TTL 3600 s (D41), `config.settings.demo`, no ClamAV (uploads stay `PENDING`), no WAF. A run against the production WAF stack was not done.
* One scan run, default policy, authenticated as one staff role. Not a substitute for a manual penetration test.
