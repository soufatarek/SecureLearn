# SecureLearn LMS — Implementation Specification (Milestone 2)

Source of truth for requirements: `docs/milestone1-design.txt`. This spec turns that design into
an implementable plan, records every decision or deviation, and splits the remaining work into
independent work packages (section 11). Builders follow this file; when it is silent, the design
document wins; when both are silent, ask (report `ESCALATE:`), do not guess.

---------------------------------------------------------------------------------------------------

## 0. Status of the foundation (already built and tested)

| Area | State |
|---|---|
| Django 5.2 LTS project, settings split base/dev/prod/test | done |
| All 31 design tables + 2 extension tables, constraints, migrations | done |
| AES-256-GCM encrypted fields with KeyProvider | done |
| Scoped RBAC core, DRF permission class, queryset scoping, catalogue seed | done |
| Hash-chained, insert-only audit log + helper | done |
| HTML sanitiser + sanitised model field | done |
| Postgres RLS (submissions, quiz_attempts, messages) + GUC middleware | done |
| Insert-only triggers (audit_logs, grade_history), DB roles and grants | done |
| Session registry, 15 min idle / 8 h absolute timeouts, revocation | done |
| JSON logging with redaction, request IDs, generic errors | done |
| Docker: postgres 16, redis 7, migrate, backend (gunicorn), worker (celery), nginx | done |
| React 18 + TS + Vite + Tailwind v4 shell, API client, auth context, guards | done |
| Feature endpoints and pages | **work packages WP1–WP7** |

How to run everything is in section 12.

---------------------------------------------------------------------------------------------------

## 1. Decisions and deviations from Milestone 1

Each item is deliberate. Do not "fix" these back without an architect decision.

| # | Decision | Why |
|---|---|---|
| D1 | **Django 5.2.x LTS** (not 6.x), DRF 3.16, Python 3.12 in Docker. | Design says Django 5; 5.2 is the LTS with security support to 2028. |
| D2 | **No django-allauth / django-otp.** TOTP via `pyotp`, passkeys via `webauthn` (py_webauthn), both against our own `mfa_factors` table. | allauth and django-otp bring their own tables that duplicate `mfa_factors`, `sessions` and `password_resets`; the design's schema is authoritative. Both libraries are audited implementations, so there is still no custom crypto. Entra ID SSO stays optional/out of scope. |
| D3 | **Session model**: Django cookie session (cache backend, Redis in prod). The `sessions` table is the server-side registry; `session_key_hash` (renamed from `refresh_token_hash` in WP3) = SHA-256 of the Django session key. | Design asks for cookie sessions with no token in the browser. The registry gives "see and end your sessions" and revocation even though session data lives in Redis. Session-key rotation on login and privilege change stays. **Superseded in part by D32 (WP3):** refresh-token rotation is now a real rotating refresh cookie, not session-key rotation. |
| D4 | `user_roles.scope_type = COURSE` → `scope_id` is a **course_offerings.id** (one course in one term/section). | Grants for TAs expire at end of term; an offering is the unit instructors teach. |
| D5 | Authorisation comes **only** from `user_roles`. `enrolments.role_in_course = INSTRUCTOR` is a roster mirror created together with the COURSE grant by the instructor-assignment service. | One source of truth for privileges. |
| D6 | Students hold one STUDENT grant at UNIVERSITY scope; their reach is narrowed by the `_own` / `_enrolled` permission suffixes (section 5). Alumni keep the grant; with no ACTIVE enrolments they are read-only by construction. | Matches "own records only; read-only after graduation". |
| D7 | Extension tables beyond the 31: **E1 `grade_change_requests`** (appeals + the "audited request" needed to change a PUBLISHED grade), **E2 `data_subject_requests`** (GDPR rights). Extension columns: **E3 `questions.options`** (JSONB, MCQ choices), **E4 `quiz_attempts.submitted_at`**. | The design lists appeals, audited grade-change requests and data-subject requests as functions but has no table for them; E3/E4 are needed to show MCQ choices and to know when an attempt is final. Total tables: 33. |
| D8 | Enum and short identifier columns are `VARCHAR(n)` + DB `CHECK (col IN (...))`; free text is `TEXT`. Email is `VARCHAR(254)` unique + case-insensitive unique index. | Bounded input; DB-enforced enums. |
| D9 | `announcements.offering_id` is **nullable**: NULL = university-wide public announcement. | Design: public announcements need no account. |
| D10 | `grades.assessment_type ∈ {ASSIGNMENT, QUIZ, FINAL}`; `assessment_id` → assignments.id / quizzes.id / course_offerings.id respectively. FINAL = overall course mark used by transcripts. | Transcripts need a course result. |
| D11 | Value sets not given in the design: enrolments.status `ACTIVE/WITHDRAWN/COMPLETED`; programmes.level `UNDERGRADUATE/POSTGRADUATE`; consents.purpose `PRIVACY_NOTICE/EMAIL_NOTIFICATIONS/ANALYTICS/RESEARCH`; one quiz attempt per student; one submission row per student per assignment (resubmission overwrites until deadline). | Needed for constraints. |
| D12 | `questions.answer_key_enc` is **write-only for every role**, including staff (GET returns `has_answer_key`). | Design: "answer key never sent to the browser". |
| D13 | No Django admin site, no `is_superuser`/`is_staff`. Bootstrap admin via `manage.py bootstrap_sysadmin`. SYSADMIN grants are refused by the API; a second SYSADMIN is created only by the two-person management command `grant_sysadmin` (WP2). | Attack surface; two-person rule for break-glass. |
| D14 | Vault, Cloudflare Tunnel, ModSecurity/CRS, pgAudit, Wazuh, Loki, WireGuard are represented as config stubs and docs (WP7), not deployed. Secrets are read through a Vault-ready interface (`apps/core/secrets.py`): Docker secret file → env var → (Vault provider stub). Production path: Vault Agent renders files into `/run/secrets`. | Coursework scope. |
| D15 | Postgres RLS uses a per-request GUC `app.current_user_id`. Defence in depth against app-logic bugs (IDOR), **not** against SQL injection (an injected statement could set the GUC); SQLi is handled by ORM-only access. | Honest threat model. |
| D16 | CSRF cookie is **HttpOnly**; the SPA gets the token from `GET /api/v1/csrf/` and keeps it in memory. | Stricter than Django's default readable cookie. |
| D17 | HIBP check fails **open** (logged as `hibp.unavailable`) if the API is unreachable. | Availability; other validators still apply. |
| D18 | Login CAPTCHA **fails closed in production**: `config/settings/prod.py` raises `ImproperlyConfigured` when `TURNSTILE_SECRET_KEY` or `TURNSTILE_EXPECTED_HOSTNAMES` is missing. A token counts only if siteverify returns `success: true` and one of those hostnames, so Cloudflare's always-pass test secret (hostname `example.com`) cannot satisfy a production list. The only way to run without CAPTCHA is the explicit opt-out `TURNSTILE_DISABLED=true`, which is logged at every process start (`config.turnstile_disabled`) and flagged by `check --deploy` (`securelearn.W001`; a missing secret without opt-out is `securelearn.E001`). Code uses the derived `settings.TURNSTILE_ENABLED`. Dev/test need no secret. | A missing secret must never silently remove a brute-force control (verifier finding on WP1). |
| D19 | **Rubrics** (extension E5): `assignments.rubric` JSONB `[{"criterion", "max_points"}]` (1-20 criteria, points sum to `max_score`) and `grades.rubric_scores` JSONB (one value per criterion). With rubric scores the server derives `score` = sum (a given `score` must match). Rubric and `max_score` are frozen once any grade exists for the assignment (409). An approved change request replaces the score and clears `rubric_scores` (history keeps both). | Design lists rubrics; JSONB on existing tables keeps the schema and the grade workflow unchanged (no new tables). |
| D20 | **No action on your own record**: nobody may enter, edit, submit, approve, return, publish, request a correction for, or decide a change to a grade on their own enrolment, mark their own quiz attempt or record their own attendance (403 `sod_violation`, audited). `/rbac/grants/` refuses a COURSE INSTRUCTOR grant to a student of that offering and maintains the INSTRUCTOR roster mirror (D5) on grant and revoke, exactly like `/academics/offerings/{id}/instructors/`. | Cross-package review: a person can be student and staff at once (design: PhD student who teaches; DEPARTMENT-scope coordinators); the grader!=approver CHECK alone does not stop self-grading. |
| D21 | **Every 403 is audited exactly once.** `audit.services.record(outcome=DENIED, request=...)` marks the request; the global exception handler audits any unmarked 403 as `authz.denied.exception` (e.g. create-time `rbac.services.require()` refusals). Django `ValidationError` maps to 400 `validation_error`; `IntegrityError` (concurrent duplicate, constraint race) maps to 409 `conflict` with no constraint details in the response. | Design: permission denials must be logged; no 500s for client errors. |
| D22 | **Audit-chain anchoring**: `manage.py anchor_audit_chain` emits an HMAC-signed head `{last_id, last_hash, rows, ts, signature}` (key `AUDIT_ANCHOR_KEY`, falls back to `SECRET_KEY`) as security event `audit.anchor` to the SIEM; `verify_audit_chain --anchor <json|file>` proves the anchored head row still exists unchanged and no rows up to it were removed. Runs automatically every hour via the Celery task `audit.anchor_audit_chain` (embedded beat in the worker container); the manage.py command remains for manual runs. | The hash chain alone cannot detect deletion of the newest rows (tail truncation). |
| D23 | **CI supply chain and SAST gates actually gate**: GitHub Actions pinned to commit SHAs (tag as trailing comment, kept current by Dependabot), `semgrep/semgrep` pinned to a version, project Semgrep rules use unanchored `**/` file globs and are run from the repo root (`semgrep scan ... .`). Reviewed exceptions use inline `# nosemgrep -- <reason>` comments, never whole-file excludes. `pip-audit -r backend/requirements.txt --strict` must exit 0. | Review found the project rules scanned 0 files in CI (include patterns are matched relative to each explicit target), the Trivy action tag `0.28.0` did not exist (`v0.28.0`), and pip-audit was invoked with an invalid flag, so three gates were silently broken. On 1 December 2026 the first GitHub run failed because `trivy-action` v0.28.0 pulled a `setup-trivy` tag that had been removed upstream; bumped to v0.36.0 (SHA-pinned, it pins `setup-trivy` by SHA itself). Gitleaks now runs as a digest-pinned CLI instead of the v2 action. First fully green GitHub run: 46611844975 (see docs/evidence/2026-12-01-github-ci.md). |
| D24 | **One third-party script: Cloudflare Turnstile.** This deviates from the Milestone 1 design statement that production builds ship no third-party scripts; the same design requires a Turnstile CAPTCHA after 3 failed logins. `api.js` is not in the bundle: `features/auth/turnstile.ts` loads it from `https://challenges.cloudflare.com` only after the server answers `captcha_required`, and the CSP admits that origin in `script-src` and `frame-src` only. **Accepted risk:** the script runs in the first-party page that holds the password field, stays loaded until a full page reload, and cannot carry SRI because Cloudflare redirects it to a changing versioned build. | Production traffic already passes through Cloudflare (TLS, WAF, Tunnel), so no new party is trusted. The widget is not the control: the server verdict is (`success` exactly true and an expected hostname, D18). |
| D25 | **No staff permission on an offering you study in** (all roles, all scopes): a user with an ACTIVE STUDENT enrolment in an offering holds no staff permission on that offering, even through a DEPARTMENT, FACULTY or UNIVERSITY grant (instructor-coordinator, HoD, dean, registrar, auditor, sysadmin alike). A *staff permission* is any code the STUDENT role does not hold in `catalogue.py` (so every `_own`/`_enrolled` code and `message.send` are unaffected). Enforced centrally in `rbac.services`: `matching_roles` returns no roles when the target's offering is one the user studies in, and `scope_q` ANDs `NOT offering IN (studied offerings)` onto every staff code's Q for models with an offering path (rows with a NULL offering, e.g. public announcements, are not excluded). Reads 404 like any out-of-scope row; the user keeps the student view (own attendance, published modules, own appeals). Staff writes that miss only because of this rule answer 403 `sod_violation`, audited with the action name (`rbac.services.blocked_by_student_rule`). The studied-offering ids are cached on the user per request. | Cross-package review: D20 only stopped actions on one's *own* record; a DEPARTMENT-scope instructor enrolled in a department offering could still read classmates' attendance, appeals and unpublished content, mark classmates, request corrections to their grades and moderate their posts. Blocking it in the two RBAC decision points covers every present and future endpoint instead of per-view guards. **Known effect:** a registrar who studies in an offering does not see that offering in transcripts/certificates they generate for others; another registrar must. |
| D26 | **The password alone never binds a second factor** (audit finding 2026-11-28, "staff first-factor TOFU"; tightened after the independent review). A session that has not passed a second factor (any account, students included) must send `enrolment_code` to `mfa/totp/confirm/` or `mfa/webauthn/register/verify/`. The requirement is **bound to the session**, not to account state: the server-side session flag `_sl_mfa_verified` is cleared by every login (`finish_login`) and set only by a successful MFA sign-in (`_MfaLoginView.succeeded`) or by binding a factor in that session (`_mfa_changed(bound=True)`). An account-state rule ("staff with no factor now") let a request queued on the user row lock behind the owner's enrolment see a factor and skip the code. Also, every step-up (`_reauth_failure`) re-reads the caller's `sessions` row once the row lock is held and answers 401 `not_authenticated` (audited DENIED) if it was revoked or expired meanwhile. The code: `POST mfa/enrolment-code/` (SELF, enrolment, throttle `auth`; 409 when the session is already verified) has the Celery task `accounts.send_mfa_enrolment_email` mint and e-mail it to the account address. `secrets.token_urlsafe(18)` (144 bits); only its SHA-256 is kept, in the cache (Redis) under the user id, TTL 15 min; at most one mail per account per minute and five per hour; a new code replaces the old one; constant-time comparison; burnt with the atomic `cache.delete` inside the transaction that creates the factor (a lost race rolls the factor back). If the mail cannot be sent, the code and its rate-limit marks are withdrawn before the task re-raises, so the autoretry mints and sends a new one. A missing or wrong code answers 400 `enrolment_code` and audits the enrol action DENIED; it neither spends the TOTP step or WebAuthn challenge nor counts toward lockout. Audit: `mfa.enrolment_code.request|issued|consumed`, then the usual `mfa.*.enrol` and `mfa_changed` e-mail. Independent of `MFA_REQUIRED_FOR_STAFF`. **One-time prompt:** sessions that predate this change, or that signed in without a factor (e.g. a student later promoted), are unverified, so they need one code to add a factor even if the account already has one; the SPA shows the code field when there is no factor yet or when the server asks for it, and hides it on 409. Code: `apps/accounts/services/enrolment.py`. | Before this, whoever first signed in with the password of an account without a factor (phished, reused, guessed) could enrol their own authenticator and keep the account, because sign-in then required the attacker's factor (trust on first use). Covering every account closes the student-then-promoted gap (a student's attacker-bound factor would otherwise survive promotion to staff). The code is out of band and mailed to the owner, so the mail also warns them that someone has their password. Mail is already the root of trust for onboarding and password reset, so no new party is trusted and the schema does not change. **Residual:** someone who controls the mailbox can still reset the password and enrol; an admin-issued code delivered in person would close that gap but needs a console bootstrap for the first SYSADMIN. |
| D27 | **Referrer-Policy: no-referrer** on every response (Django `SECURE_REFERRER_POLICY` and nginx). The SPA's API client sets `referrerPolicy: 'strict-origin'` **per fetch** for its own same-origin `/api/v1` calls. | M05-04. On HTTPS, Django's CSRF check needs `Origin` or `Referer`. Per the Fetch spec, `Origin` can be serialised as `null` when the document policy is `no-referrer`, and Django then rejects (`null` is not a trusted origin). Accepting `Origin: null` would also accept sandboxed or `data:` origins, so that is refused. The per-request override only affects first-party requests, sends at most our own origin, and leaks nothing cross-site. `VideoEmbed` already overrides per element for YouTube/Vimeo (they refuse embeds without a referrer). |
| D28 | **Argon2id m=64 MiB (65536 KiB), t=3, p=4** via `apps.accounts.hashers.SecureLearnArgon2PasswordHasher` (subclass, same `algorithm = "argon2"`). It replaces Django's Argon2 hasher as the first entry. Existing hashes (Django default m=100 MiB, t=2, p=8) are upgraded on the next successful password check through Django's `must_update`. | M01-05 asks for at least 64 MiB and 3 iterations. 64 MiB x 3 costs about the same as the old 100 MiB x 2, so login latency does not change. |
| D29 | **15 min sliding idle, 8 h absolute** (`SESSION_COOKIE_AGE = 900`, `SESSION_ABSOLUTE_TIMEOUT_SECONDS = 28800`). | M06-06. |
| D30 | **Attempt limiter with exponential backoff** (`apps/accounts/services/attempts.py`) on login, refresh and password reset. It keys on the client IP and on the SHA-256 of the normalised e-mail (unknown e-mails are keyed the same way, so nothing can be enumerated). It returns 429 `rate_limited` with `Retry-After`. It never sleeps server-side. **Amendment (WP1 review, 2026-12-05):** the SRS wording "5 failures per IP and per account" is enforced as **5 per IP+account pair and 5 per account (both with backoff)**, plus an **IP-only counter that is threshold-only (no backoff) at 50 per window** (`LOGIN_IP_FAILURE_THRESHOLD`, `RESET_IP_REQUESTS_PER_WINDOW`, configurable). Deviation from the SRS literal "5 per IP": a hard 5-per-IP limit lets one attacker behind a campus NAT lock every student out of sign-in. IPs are normalised before keying (IPv4 as-is, IPv6 to its /64, `apps/core/net.py`). The limiter is atomic: `attempts.reserve` counts the attempt with `cache.incr` before credentials are checked and decides from the returned count; success resets the account and pair keys and only releases (never clears) the IP-only key; a valid password-reset confirm also resets the owner's account and pair keys; a CAPTCHA refusal, a malformed MFA body, a weak new password on reset confirm and the password stage of an MFA login are not counted. When the client IP is unknown the IP keys are skipped and an error is logged. **Refresh keys (WP3):** `POST refresh/` keys failures on the session family (5, backoff), the IP+family pair (5, backoff) and the IP alone (`REFRESH_IP_FAILURE_THRESHOLD`, 50, threshold-only), with the same `network_prefix` IP normalisation. Settings: `REFRESH_FAILURE_THRESHOLD = 5`, `REFRESH_IP_FAILURE_THRESHOLD = 50`. Only an invalid, reused, mis-bound or inactive refresh cookie counts; a missing cookie or session (`no_session`), a benign retry and a drift answer do not. | M08-02: at most 5 failures per 15 min per IP and per account, with backoff. Server-side sleeping would tie up gunicorn workers (DoS).  |
| D31 | **Strict input everywhere.** (a) Every serializer rejects keys that are not writable fields (`apps.core.serializers.StrictFieldsMixin`). (b) A middleware rejects query parameters a view does not declare, and repeated parameters. (c) Every path variable uses a typed converter (`uuid` or an enum regex). | M05-02, constraint 3. |
| D32 | **Session-bound EdDSA access JWT plus a rotating refresh cookie.** This supersedes D3's "refresh rotation = session-key rotation". An authenticated API request needs **both** the existing server-side session cookie **and** `Authorization: Bearer <JWT>`, and they must name the same user and registry row (`sid`). The refresh token lives only in the `__Host-refresh_token` cookie (`sl_refresh` in dev), rotates on every `POST /auth/refresh/`, and a replayed one revokes the whole family (the `sessions` row). Revocation adds every live `jti` to a cache (Redis) deny-list. The JWT carries **no roles or permissions**: authorisation stays server-side per request. Implementation: `services/tokens.py` (PyJWT, Ed25519, `kid` = RFC 7638 thumbprint, header exactly `alg/typ/kid`, `typ: at+jwt`), `core/authentication.SessionBoundJWTAuthentication`, `RefreshView`. `POST refresh/` uses `CsrfOnlySessionAuthentication` (CSRF enforced, any `Authorization` header ignored) so a stale bearer cannot block a refresh. **Reuse grace window (WP3 review):** `REFRESH_REUSE_GRACE_SECONDS = 30`. A rotated token presented again is a benign lost-response retry, not reuse, only if ALL hold: it was rotated within the grace window; its direct successor (generation + 1) exists and is unused (checked under `select_for_update`); the request's Django session is the family's own (`sid`); the family is active; and the device binding is intact. The server then marks the successor used, deny-lists its access `jti`, issues generation `max + 1` and answers 200, and the family stays live. Anything else (older than the window, successor already used so the token is two generations old, another session, revoked family) revokes the family as `REFRESH_REUSE`. Deny-list writes happen in `transaction.on_commit` with one `cache.set_many`; a cache failure is logged, never raised (the registry check still refuses the tokens). Anonymous token rejections are audited at most once per network prefix and code per minute (every one is still in the security log). `POST logout/` accepts the session cookie plus CSRF without a bearer, so a user with an expired token can still sign out. | M06-03/04/06 with the least code churn. The Django session keeps holding pre-auth and MFA state (D26) and drives the RLS GUC, so none of that code moves. A stolen access token is useless without the HttpOnly session cookie, and the cookies are useless without the in-memory token. CSRF protection stays exactly as it is. |
| D33 | **Device binding = invalidation on drift.** `device_hash = HMAC-SHA256(SECRET_KEY-derived, ua_family + "\|" + network_prefix)`, where the prefix is IPv4 /24 or IPv6 /56 (`apps.core.net.network_prefix`). It is checked on every authenticated request (`SessionPolicyMiddleware`) and on refresh. On mismatch the session is revoked (`DEVICE_DRIFT`) and the API answers 401 `session_drift`. No step-up flow. Prefixes are only compared within one address family: a switch between IPv4 and IPv6 with the same browser family is not drift (the binding is re-based on the new family, so drift inside it is detected from then on); a browser-family change is drift in any case. | M06-05 allows step-up **or** invalidation. Invalidation is smaller and fails safe. Known cost: users who change networks mid-session (mobile, VPN, iCloud Private Relay) must sign in again. |
| D34 | **Coursework files.** Stored as a UUIDv4 name with no extension in a Docker volume outside any web root. Validated by extension allowlist, declared MIME, magic bytes and structure checks. Scanned asynchronously by clamd (INSTREAM). **Fail closed:** a file can be downloaded (by anyone, the owner included) only when `CLEAN`. If clamd is unavailable the file stays `PENDING`. A detection moves the file to quarantine. Postgres RLS on `submission_files` mirrors `submissions`. | M02-01..04. |
| D35 | **Grade versioning.** `grades.version` increments on every write. `GET grades/{id}/` returns `ETag: "<version>"`. `PATCH grades/{id}/` **requires** `If-Match: "<version>"`: missing or `*` gives 428 `precondition_required`; a weak tag, a malformed tag or a stale version gives 412 `precondition_failed`. The version is compared inside the row lock (`edit_draft`), so two writers holding the same version cannot both succeed. | M03-04. An explicit integer is easier to test and to explain than a timestamp hash. |
| D36 | **Signed transcripts.** A dedicated Ed25519 key (`TRANSCRIPT_SIGNING_KEY`, never the JWT key; prod refuses a key whose public half equals the JWT key's) signs a canonical JSON payload. The issued payload, its hash and its signature are stored in `issued_transcripts`. A public `POST records/transcripts/verify/` takes `{transcript_id, sha256}` (the PDF's QR code carries both in a URL fragment); `GET records/transcripts/public-keys/` publishes the transcript public key. Only the backend mounts the key: the worker and migrate job run with `REQUIRE_TRANSCRIPT_SIGNING_KEY=false` (prod still refuses them a key equal to the JWT key). Retired transcript public keys live in `TRANSCRIPT_PREVIOUS_PUBLIC_KEYS` (rotation and revocation by kid: `docs/ops/key-rotation.md`); a Postgres trigger lets `issued_transcripts` change only by `revoked_at` NULL to a timestamp and refuses DELETE. Erasure revokes a student's issued transcripts (verification then answers `valid: false`) and keeps the signed payload under the academic-record retention basis. | M04-02. Key separation. The UUIDv4 id is unguessable, so verification discloses nothing to anyone who does not already hold the PDF. |
| D37 | **Recovery codes.** 10 codes of 80 random bits (16 Crockford base32 chars shown as `XXXX-XXXX-XXXX-XXXX`), hashed with a lighter Argon2id profile (m=19 MiB, t=2, p=1; `RecoveryCodeHasher`), single use (row lock), shown once. Using one counts as a second factor (marks the session MFA-verified, D26). Removing the last factor, or erasure, deletes the codes. | M01-06. NIST SP 800-63B: look-up secrets under 112 bits must be stored with a password hash. The lighter profile keeps generating 10 codes under about 0.3 s. |
| D38 | **CISO dashboard** (`GET audit/dashboard/`) uses the existing `audit.view` permission (AUDITOR, SYSADMIN), so the catalogue does not change. Backup status comes from audit rows written by a `SERVICE:backup` actor through `manage.py record_backup_event`, called by the host backup scripts; the newest row (by timestamp) per kind decides OK / STALE / FAILED / UNKNOWN. | M10-02, SERVICE_ACCOUNT actor. Tamper-evident, and adds no new storage. |
| D39 | **Demo tooling gate.** `DEMO_TOOLS_ENABLED` is True only in `dev.py`, `test.py` and the new `demo.py`, and is hard-coded False in `prod.py`. `demo.py` = prod settings + the flag, and refuses to load unless `FRONTEND_ORIGIN`'s host is `localhost` or `127.0.0.1`. Demo commands check the flag **and** the host again. | Constraint 4 (deterministic seed) without a password-less backdoor on a real deployment. The local Docker stack runs prod settings, so a separate module is needed. |
| D40 | **OpenAPI is generated offline** (drf-spectacular in requirements-dev only, `config/settings/schema.py`). No schema URL is served in any environment. | Constraint 4 without publishing an attack map. |
| D41 | **DAST-only setting:** under `demo.py` only, `DEMO_JWT_ACCESS_TTL_SECONDS` (up to 3600) replaces the access-token TTL so one ZAP active scan stays authenticated. `prod.py` never reads it and caps `JWT_ACCESS_TTL_SECONDS` at 900. | ZAP cannot run the refresh rotation itself. Recorded as a test-environment deviation in the evidence. |
| D42 | **Internal transport: TLS on every internal hop where we control both ends (TLS 1.3 enforced for gunicorn and Redis, verify-full for Postgres), plus mTLS on the gateway-to-API hop.** A new private **SecureLearn Internal Service CA** (ECDSA P-384, 5 years, `pathlen:0`) lives in `secrets/tls/internal/`. It is separate from the Postgres CA, which stays unchanged. Leaf certificates are ECDSA P-256, valid 397 days. (a) **nginx to gunicorn: mTLS, TLS 1.3 only.** gunicorn uses `cert_reqs = CERT_REQUIRED` with the internal CA, and nginx verifies the name `backend` (`proxy_ssl_verify on`). Only two certificates carry `clientAuth`: `nginx-client` (clientAuth only) and `backend` (serverAuth plus clientAuth, needed only for its own healthcheck call over loopback). The redis and minio certificates are serverAuth only, and OpenSSL refuses them as client certificates (EKU purpose check). (b) **backend, worker and migrate to Redis: TLS 1.3**, verified against the CA and the hostname, with `requirepass` kept. The plaintext port is off (`--port 0`), and Redis runs as uid 999 instead of root. (c) **Postgres: unchanged** (`verify-full`, SCRAM, its own CA; the server accepts TLS 1.2 or later and the current client library negotiates TLS 1.3, which `check-internal-tls.sh` T10 confirms). `prod.py` now refuses any other `DB_SSLMODE`. (d) Existing verified hops stay as they are: Cloudflare edge to cloudflared (outbound tunnel, authenticated by the tunnel credential), cloudflared to WAF (Origin CA cert verified by the tunnel), WAF to nginx (`PROXY_SSL_VERIFY on` against the Origin CA root, `prod.yml`). (e) The backup host's `mc` to MinIO (WP7c) uses TLS with the internal CA plus an access key. **Deviations (documented, not fixed):** worker to clamd stays plain TCP because clamd has no TLS. It runs on the `internal` `scan` network, whose only members are the worker and clamd. backend/worker to Mailpit is plain SMTP, from the temporary local mail catcher overlay (R19, `mailcatcher.yml`). Production mail uses `EMAIL_USE_TLS=true`, and the overlay must be removed before real mail is sent. Loki, Promtail and Vault Agent are not deployed (D14). | M07-01 asks for TLS on internal service-to-service links. M08-03 and constraint 5.1 ask that the internet-facing tier reaches the PII tier only through mTLS and validated JWTs. Here the only "cloud frontend" is Cloudflare's edge, which reaches the origin only through the outbound tunnel. Inside the origin, the gateway tier (WAF plus nginx, the only internet-reachable containers) holds no DB credential, has no route to `data`, and reaches the API only over mTLS. The API still validates the JWT and session (D32). IPsec was rejected because there is no second site. Client certificates for Redis were rejected: the password plus server-authenticated TLS already gives confidentiality, integrity and server identity, and three more client certificates would add rotation work but no new property on an `internal` network. Costs: TLS handshake CPU (kept low by one cached `SSLContext` per gunicorn worker, upstream keepalive and session reuse); one Redis restart at cutover signs everyone out once; certificates expire after 397 days (`gen-internal-certs.sh --check` goes into the monthly ops check). **Status after WP7a:** M07-01 Met with deviation (clamd, Mailpit); M08-03 Met with deviation (Cloudflare Tunnel instead of IPsec or mTLS at the edge, with mTLS from gateway to API); 5.1 Met. |
| D43 | **M07-02: free text about a student's grade is column-encrypted; numeric scores stay plaintext.** `grade_change_requests.reason/decision_note` and `grade_history.reason` are `EncryptedTextField` (`*_enc` BYTEA, AES-256-GCM, AAD `table.column|pk`, existing rotation; `grade_history` rotation must run as the table owner through the `migrate` service). Rule **R-ENCRYPT-FREETEXT**: any future free-text field about a student's conduct, health, circumstances or a grade decision must be an `EncryptedTextField`. Numeric scores stay `NUMERIC` (SQL aggregates and CHECKs); RLS on `grades` is not claimed (residual risk 13). **Backups:** the migration rewrites both tables (`CLUSTER`) so the dropped plaintext columns are physically gone from the live database, but WAL archives and base backups taken before the rewrite still hold the plaintext; they age out with the 35-day backup retention (key-rotation and backup-restore procedures unchanged). | Free text can hold special-category data and is never aggregated; scores are. |
| D44 | **M09-01 tiered storage and M09-02 WORM backups through an on-prem MinIO object tier.** Hot: PostgreSQL `pgdata` and `uploads` on the local array. Warm: MinIO (S3-compatible, Chainguard image pinned by digest, single node) on the new `internal` `storage` network only (no published port, console off, TLS with the internal CA). Bucket `securelearn-backups` is created `--with-lock` with default **Object Lock COMPLIANCE 30 days**, lifecycle expiry at 35 days and a 20 GiB default quota (`WARM_QUOTA`, at most 25% of free disk); it receives each nightly GPG dump, globals and uploads tar and each weekly base backup (with `.sha256` and `.sig`). Cold: rotated offline drive and off-site rsync. Cloud/static: lecture video is embedded from YouTube or Vimeo, SPA assets are `immutable` at Cloudflare's edge. Credentials are Docker secrets; the root credential is mounted only into `minio` and `minio-init`, and the backup scripts use the least-privilege user `securelearn-backup-writer` (PutObject, GetObject, ListBucket on that bucket; no delete, retention change or admin). `mc-transfer.sh` also requires each uploaded object to be locked for at least 29 more days, so a root user who shortens the bucket default is noticed at once. **Deviations:** (1) the object tier is private on-prem storage, not public cloud (M07-03: every backup holds PII); (2) WORM is enforced by the MinIO API on the same host, so host root can delete the volume or change the clock and the offline drive stays the last line (production: a separate storage node); (3) WAL is not copied to the warm tier, so the immutable copy has RPO 24 h. Upstream MinIO no longer publishes community images, so the digest is re-pinned monthly (residual risk 17). | In COMPLIANCE mode no credential, root included, can shorten the retention or delete a locked version, so a stolen app, backup or MinIO credential cannot destroy recent backups. Evidence: `docs/evidence/2026-12-05-minio-object-lock.md`. |
| D45 | **M06-07 DPoP and M07-05 per-user crypto-erasure stay out (P3), and a restore replays erasures.** DPoP would need a non-extractable WebCrypto key in the SPA, a proof on every request and server-side proof validation: high regression risk; covered meanwhile by the cookie-bound session (D32), device binding (D33), a 15-minute TTL, refresh rotation with reuse detection and the jti deny-list. Crypto-erasure would need per-student DEKs and a per-student backup format, which conflicts with whole-database `pg_dump` and the immutable tier; covered by anonymising the live row, by encrypted backups that expire after 35 days (lock 30 days), and by the mandatory **erasure replay** after any restore (`docs/ops/backup-restore.md`). | Residual risks are bounded by existing controls and stated in the RTM. |

---------------------------------------------------------------------------------------------------

## 2. Repository layout

```
securelearn/
├── docker-compose.yml            # postgres, redis, migrate, backend, worker, nginx, test (profile)
├── .env.example                  # non-secret overrides only
├── secrets/                      # git-ignored; generated by deploy/scripts/init-secrets.sh
├── deploy/
│   ├── nginx/{Dockerfile,nginx.conf,rate-limits.conf,security-headers.conf,spa-csp.conf,proxy-api.conf}
│   ├── postgres/init/01-roles.sh # lms_migrate / lms_app / lms_readonly / lms_audit
│   └── scripts/init-secrets.sh
├── docs/{milestone1-design.txt, SPEC.md, SRS_CONFORMANCE_SPEC.md, api/, ops/, evidence/}
├── loadtest/                     # k6 exam-peak script and README (WP5)
├── backend/
│   ├── manage.py  pyproject.toml  requirements.txt  requirements-dev.txt
│   ├── Dockerfile  gunicorn.conf.py  conftest.py
│   ├── config/{settings/{base,dev,prod,test,demo,schema}.py, urls.py, celery.py, wsgi.py, asgi.py}
│   └── apps/
│       ├── core/            # shared security foundation (FROZEN)
│       ├── accounts/        # identity tables; WP1 adds the auth API
│       ├── rbac/            # roles/permissions/grants + RBAC core; WP2 adds the grants API
│       ├── administration/  # no models; WP2 user management
│       ├── academics/       # WP3
│       ├── delivery/        # WP4
│       ├── assessment/      # WP5
│       ├── records/         # no models; WP6 transcripts, certificates, reports, exports
│       ├── privacy/         # data_subject_requests; WP6
│       └── audit/           # audit_logs + writer (FROZEN); WP6 adds the viewer API
└── frontend/
    ├── package.json  vite.config.ts  tsconfig.json  eslint.config.js  index.html
    └── src/
        ├── main.tsx  index.css
        ├── app/       # router, guards, shell, feature registry (FROZEN)
        ├── auth/      # AuthContext (FROZEN)
        ├── lib/       # api client, shared types, useApiGet (FROZEN)
        ├── components/# SafeHtml, VideoEmbed, ui kit (FROZEN)
        ├── pages/     # Home, Dashboard, NotFound, Forbidden (FROZEN)
        ├── test/      # setup + foundation tests
        └── features/<auth|admin|academics|delivery|assessment|records|privacy|audit>/
            └── routes.tsx  # each feature's registration point
```

---------------------------------------------------------------------------------------------------

## 3. Runtime architecture

Request path: Browser → (prod: Cloudflare WAF → Tunnel) → **nginx** (TLS, headers, CSP, rate limits,
1 MB cap except the 11 MB coursework upload route, SPA static files) → **gunicorn/Django** → PostgreSQL 16 / Redis 7. Celery worker for
email, exports, similarity checks and antivirus scans of coursework files (ClamAV, D34).

Docker networks: `edge` (published, nginx only), `app` (internal: nginx↔backend), `data`
(internal, no internet route: backend/worker/migrate↔postgres/redis), `egress` (backend/worker
outbound for HIBP, SMTP, Turnstile; restrict with a host egress allow-list, WP7), `scan` (internal: worker↔clamd
only, the backend does not join; clamd has no internet route), `clamav_updates` (outbound for the freshclam container only), `storage` (internal: the optional MinIO warm tier, `minio`, `minio-init` and `mc-backup` only, D44). The `uploads` volume
(coursework files, outside any web root) is mounted in backend and worker only. No DB/Redis port
is published. Containers are non-root, `read_only`, `cap_drop: ALL`, `no-new-privileges`.

Database roles (created by `deploy/postgres/init/01-roles.sh`):

| Role | Used by | Rights |
|---|---|---|
| `postgres` | nobody at runtime (test profile only) | superuser |
| `lms_migrate` | one-shot `migrate` service | owns schema; DDL |
| `lms_app` | backend, worker | DML only, NOBYPASSRLS; no UPDATE/DELETE/TRUNCATE on `audit_logs`, `grade_history` |
| `lms_readonly` | reporting/QA | SELECT |
| `lms_audit` | auditors' tooling | SELECT on `audit_logs` |

Django middleware order (`config/settings/base.py`) — do not reorder:

1. `core.RequestIDMiddleware` – request ID (reuses nginx `X-Request-ID` if well-formed), client IP
2. `core.BodySizeLimitMiddleware` – 413 above 1 MB (above `UPLOAD_MAX_REQUEST_BODY_BYTES`, 10 MiB + 256 KiB, for `POST` to the coursework upload route)
3. `audit.services.AuditFlushMiddleware` – writes buffered DENIED/ERROR audit rows after the view transaction
4. Django `SecurityMiddleware`, `csp.CSPMiddleware`, `core.SecurityHeadersMiddleware` (Permissions-Policy, `Cache-Control: no-store` on /api)
5. Sessions, Common, CSRF, Authentication
6. `accounts.SessionPolicyMiddleware` – rejects sessions not in the registry, revoked, expired, older than 8 h, or of non-ACTIVE users
7. `core.QueryParamAllowlistMiddleware` – 400 for undeclared or repeated query parameters on `/api/` (D31)
8. `core.DatabaseUserContextMiddleware` – sets log context and the RLS GUC; clears it afterwards
9. Clickjacking

---------------------------------------------------------------------------------------------------

## 4. Security controls → implementation map

| Design control | Where |
|---|---|
| Argon2id, ≥12 chars, common/numeric/similarity, HIBP, max 256 | `settings.PASSWORD_HASHERS`, `AUTH_PASSWORD_VALIDATORS`, `apps/accounts/validators.py` |
| Cookies HttpOnly, Secure, SameSite=Strict, `__Host-` prefix | `settings/base.py`, `settings/prod.py` |
| CSRF on every write incl. anonymous (login CSRF) | `apps/core/authentication.py` (`SessionBoundJWTAuthentication`, `CsrfFailed`) |
| 15 min idle, 8 h absolute, revocation, new session ID per login | `SESSION_COOKIE_AGE`, `SessionPolicyMiddleware`, `services/sessions.start_session` |
| Deny by default, scoped RBAC, object-level checks | `apps/rbac/{services,permissions}.py` |
| Staff must use MFA | `ScopedPermission` (always) and `IsActiveUser` (except views marked `mfa_enrolment_allowed`, see 8.1) raise `mfa_required` (setting `MFA_REQUIRED_FOR_STAFF`) |
| SoD: grader ≠ approver; no self-grant; no action on own record (D20) | DB CHECKs `grades_approver_not_grader`, `user_roles_granted_by_not_self`; `rbac.services.grant_role`; `assessment.services.grading.forbid_own_record` |
| AES-256-GCM column encryption, key rotation | `apps/core/crypto.py`, `apps/core/fields.py` |
| HTML sanitised on write; DOMPurify on render; no `dangerouslySetInnerHTML` | `apps/core/sanitiser.py`, `SanitisedHTMLField`, `frontend/src/components/SafeHtml.tsx`, `eslint.config.js` |
| RLS on submissions, submission_files, quiz_attempts, messages | `apps/core/migrations/0001_postgres_security.py`, `apps/core/db.py` |
| Insert-only, SHA-256 hash-chained audit log; signed head anchors (D22) | `apps/audit/{models,services}.py`, trigger in core migration, `anchor_audit_chain` |
| Insert-only grade_history | `InsertOnlyModelMixin` + trigger |
| Optimistic concurrency on grade edits: ETag / `If-Match` (D35) | `Grade.version`, `assessment.views.GradeDetail`, `services/grading.edit_draft` |
| MFA recovery codes: Argon2id-hashed, single use, shown once (D37) | `apps/accounts/services/recovery.py`, `RecoveryCodeHasher` |
| Ed25519-signed transcripts with a public verifier (D36) | `apps/records/{signing,pdf}.py`, `IssuedTranscript`, `TRANSCRIPT_SIGNING_KEY` |
| CISO dashboard and backup-event audit rows (D38) | `apps/audit/dashboard.py`, `record_backup_event`, `deploy/backup/*.sh` |
| JSON-only API, 1 MB cap, 100 req/min/user; multipart only on the coursework upload route (10 MB files) | DRF settings, `BodySizeLimitMiddleware`, nginx `client_max_body_size` (regex location), WAF rule 10005 |
| Coursework files: allowlist, magic bytes, sandboxed storage, ClamAV quarantine, fail closed (D34) | `apps/assessment/services/{uploads,av}.py`, `apps/assessment/tasks.py`, `SubmissionFile` RLS (assessment migration 0003) |
| Login CAPTCHA after 3 failures, fail-closed config, hostname-bound tokens (D18) | `TURNSTILE_ENABLED` and `TURNSTILE_EXPECTED_HOSTNAMES` in `settings/base.py`, required in `settings/prod.py`, `apps/core/checks.py`, `verify_turnstile` |
| Generic errors with request ID; DEBUG off; every 403 audited (D21) | `apps/core/exceptions.py`, `apps/core/views.py` |
| JSON logs, UTC, redaction of secrets | `apps/core/logging.py` |
| CSP, HSTS, nosniff, Referrer-Policy, Permissions-Policy, COOP/CORP | django-csp (API), `deploy/nginx/*.conf` (SPA) |
| No source maps; no third-party scripts except Cloudflare Turnstile (D24) | `vite.config.ts` (`sourcemap: false`), nginx denies `*.map`, `deploy/nginx/spa-csp.conf` |
| Video allow-list; server never fetches user URLs | `settings.VIDEO_EMBED_ALLOWED_HOSTS`, `VideoEmbed.tsx`; rule R-NOFETCH |
| security.txt / "Report a security problem" | `frontend/public/.well-known/security.txt`, footer link |

---------------------------------------------------------------------------------------------------

## 5. RBAC: permission catalogue, role matrix, scope semantics

Authoritative file: `backend/apps/rbac/catalogue.py` (FROZEN; seeded by migration
`rbac.0002_seed_catalogue` and `manage.py sync_rbac`).

### 5.1 Scope semantics

A grant = (role, scope_type, scope_id, valid_from, valid_to). Active when
`valid_from <= now < valid_to (or valid_to NULL)` and the user's status is ACTIVE.

| Scope type | scope_id | Reaches |
|---|---|---|
| UNIVERSITY | NULL | everything |
| FACULTY | faculties.id | departments of the faculty and everything below |
| DEPARTMENT | departments.id | courses, offerings and their content in the department |
| COURSE | course_offerings.id | that offering and its content |

Each scoped model declares `rbac = ScopePaths(faculty=…, department=…, offering=…, owner=(…))`
(`apps/core/scoping.py`, helper `via_offering()`). Permission-code suffix decides the filter:

* `*_own` → rows where an owner path equals the user (e.g. `grade.view_own`: `enrolment__user_id`).
* `*_enrolled` → rows whose offering has an **ACTIVE STUDENT** enrolment for the user.
* other codes → rows inside the grant's scope via the model's paths. A model without the path for
  a scope type is reachable only through UNIVERSITY grants (deny by default).

Allowed scope per role: STUDENT {UNIVERSITY}; INSTRUCTOR {COURSE, DEPARTMENT}; HOD {DEPARTMENT,
FACULTY}; REGISTRAR {UNIVERSITY, FACULTY}; AUDITOR {UNIVERSITY}; SYSADMIN {UNIVERSITY}.

Who can grant (`GRANTABLE_ROLES`): via `role.grant` — SYSADMIN → any role (API refuses SYSADMIN,
see D13), REGISTRAR → STUDENT, INSTRUCTOR; via `instructor.assign` — HOD → INSTRUCTOR within
scope. Never to oneself (service + DB CHECK).

### 5.2 Catalogue and matrix

S = STUDENT, I = INSTRUCTOR, H = HOD, R = REGISTRAR, A = AUDITOR, X = SYSADMIN.

| Permission | S | I | H | R | A | X | Meaning |
|---|---|---|---|---|---|---|---|
| user.view | | | | ● | ● | ● | list/view accounts (no profile) |
| user.lookup | | | ● | ● | | ● | id + name + email search (ACTIVE users, ≥ 3 chars, ≤ 20 rows) |
| user.create | | | | ● | | ● | create accounts |
| user.update | | | | ● | | ● | status/name changes (only accounts whose roles you could grant) |
| profile.view_sensitive | | | | ● | | | decrypt national ID etc. (audited) |
| role.view | | | ● | ● | ● | ● | view grants |
| role.grant | | | | ● | | ● | grant (matrix-limited) |
| role.revoke | | | | ● | | ● | end grants |
| role.review | | | ● | | | ● | termly access review |
| system.view_settings | | | | | | ● | non-secret settings |
| faculty/department/programme/term/course.manage | | | | ● | | | structure CRUD |
| offering.manage | | | | ● | | | offerings CRUD/status |
| offering.view | | ● | ● | ● | | | offerings in scope |
| enrolment.manage | | | | ● | | | enrol/withdraw |
| enrolment.view | | ● | ● | ● | | | rosters in scope |
| enrolment.view_own | ● | | | | | | own enrolments |
| instructor.assign | | | ● | | | | assign instructors |
| content.manage | | ● | | | | | modules/content |
| content.view | | ● | ● | | | | incl. unpublished |
| content.view_enrolled | ● | | | | | | published only |
| announcement.manage / .view | | ● / ● | – / ● | | | | course announcements |
| announcement.view_enrolled | ● | | | | | | |
| announcement.manage_public | | | | ● | | ● | university-wide |
| forum.view / forum.post / forum.moderate | | ● ● ● | ● – – | | | | |
| forum.view_enrolled / forum.post_enrolled | ● ● | | | | | | |
| message.send | ● | ● | ● | ● | | | private messages |
| attendance.manage | | ● | | | | | |
| attendance.view | | ● | ● | ● | | | |
| attendance.view_own | ● | | | | | | |
| assignment.manage / .view | | ● / ● | – / ● | | | | |
| assignment.view_enrolled | ● | | | | | | |
| submission.create_own / .view_own | ● ● | | | | | | |
| submission.view | | ● | ● | | | | |
| quiz.manage / quiz.view | | ● / ● | – / ● | | | | |
| quiz.view_enrolled / quiz.attempt_own | ● ● | | | | | | |
| quiz_attempt.view | | ● | ● | | | | |
| quiz_attempt.view_own | ● | | | | | | |
| quiz_attempt.grade | | ● | | | | | mark essays |
| grade.enter | | ● | | | | | DRAFT entry/submit |
| grade.view | | ● | ● | ● | | | |
| grade.view_own | ● | | | | | | PUBLISHED only |
| grade.approve | | | ● | | | | never own |
| grade.publish | | ● | | | | | APPROVED → PUBLISHED |
| grade_history.view | | ● | ● | ● | ● | | |
| grade_request.create | | ● | | ● | | | corrections |
| grade_request.create_own / .view_own | ● ● | | | | | | appeals |
| grade_request.view | | ● | ● | ● | | | |
| grade_request.decide | | | ● | | | | never own request |
| transcript.view | | | ● | ● | | | |
| transcript.view_own | ● | | | | | | incl. alumni |
| certificate.view | | | | ● | | | |
| certificate.view_own | ● | | | | | | |
| report.view | | ● | ● | ● | | | dashboards |
| report.export | | | ● | ● | | | audited, rate-limited |
| audit.view | | | | | ● | ● | |
| audit.verify | | | | | ● | | |
| dsr.view | | | | | ● | ● | |
| dsr.process | | | | ● | | ● | |

SELF endpoints (no permission code; any authenticated ACTIVE user acting on `request.user`, no
object id from the client): own profile, password change, own sessions, own MFA factors, own
consents, own data-subject requests, own data export, messaging inbox/sent.

---------------------------------------------------------------------------------------------------

## 6. Backend conventions (all work packages)

### 6.1 Writing an endpoint

```python
# apps/<app>/views.py
from rest_framework import viewsets, mixins
from apps.rbac.permissions import ScopedQuerysetMixin, IsActiveUser
from apps.rbac.services import require, target_for
from apps.audit.services import record

class AssignmentViewSet(ScopedQuerysetMixin, viewsets.ModelViewSet):
    serializer_class = AssignmentSerializer
    queryset = Assignment.objects.select_related("offering").order_by("due_at")
    required_permissions = {                      # deny by default: missing key = 403
        "list": ("assignment.view", "assignment.view_enrolled"),
        "retrieve": ("assignment.view", "assignment.view_enrolled"),
        "create": "assignment.manage",
        "partial_update": "assignment.manage",
        "destroy": "assignment.manage",
    }

    def get_queryset(self):                       # nested route: also filter by URL parent
        return super().get_queryset().filter(offering_id=self.kwargs["offering_id"])

    def perform_create(self, serializer):         # create has no object yet → check the parent
        offering = get_object_or_404(CourseOffering, pk=self.kwargs["offering_id"])
        require(self.request.user, "assignment.manage", target_for(offering))
        obj = serializer.save(offering=offering)
        record("assignment.create", request=self.request, object_type="assignment", object_id=obj.pk)
```

Rules (a verifier checks every one):

* **R-PERM** Every view sets `required_permissions` (or is a documented public/SELF view with
  `permission_classes = [AllowAny]` / `[IsActiveUser]`). Never set `authentication_classes = []`.
* **R-SCOPE** Every queryset returned to a client goes through `ScopedQuerysetMixin` or
  `rbac.services.scope_filter`. Out-of-scope ids must yield 404, never 403 or data.
* **R-PARENT** Nested routes verify the parent object with the action's permission
  (`require(user, perm, target_for(parent))`) before creating children.
* **R-OWNER** Ownership fields (`student`, `author`, `graded_by`, `requested_by`, `granted_by`, …)
  are set from `request.user` on the server, never read from the request body.
* **R-SELF-RECORD** (D20) Staff actions on a student record call
  `assessment.services.grading.forbid_own_record` (or an equivalent check): nobody acts on their own record.
* **R-SERIALIZER** Explicit `fields = [...]` lists (never `__all__`); read-only for ids, owners,
  timestamps, status fields changed by workflow actions; never serialise `password`,
  `answer_key`, any encrypted field (except the documented SELF/profile endpoints), `token_hash`,
  `session_key_hash`, `device_hash`, any refresh token or its hash.
* **R-TIME** Deadlines, quiz timers, lateness use `django.utils.timezone.now()` only. Client
  timestamps are ignored.
* **R-AUDIT** Call `apps.audit.services.record(action, request=…, object_type=…, object_id=…, outcome=…)`
  for: logins/MFA/password events, permission denials (automatic, D21), role and grade changes,
  sensitive-record reads, admin actions, exports. Action names are `resource.verb`
  (e.g. `grade.publish`, `auth.login`). Never put personal data or secrets in an audit row.
* **R-SQL** ORM only. No `raw()`, `extra()`, `cursor.execute` (except foundation code). No string-
  built lookups from user input (`order_by` must use an allow-list).
* **R-NOFETCH** The server never fetches a user-supplied URL.
* **R-HTML** Rich text goes into `SanitisedHTMLField` columns; plain-text columns are rendered as
  text on the client. Do not call `mark_safe` anywhere.
* **R-ENC** Encrypted fields are written only via `save()`/`create()`. Never log them.
* **R-RLS** Code that touches `submissions`, `quiz_attempts` or `messages` outside an HTTP request
  (Celery task, management command) wraps the work in `apps.core.db.rls_user(user_id)`.
* **R-THROTTLE** Login/MFA/reset views: `throttle_scope = "auth"`; exports: `"export"`; messages
  and forum posts: `"message"`.
* **R-ERRORS** Raise DRF exceptions (`ValidationError({"field": [...]})`, `PermissionDenied`,
  `NotFound`) – the global handler produces the error envelope. Business-rule conflicts use
  HTTP 409 with `raise Conflict("message")` defined in your app as
  `class Conflict(APIException): status_code = 409; default_code = "conflict"`. Django
  `ValidationError` → 400 and `IntegrityError` → 409 are mapped globally (D21).
* **R-ORDER** List querysets have a deterministic `order_by` (pagination).

### 6.2 API conventions

* Base path `/api/v1/<app prefix>/` (prefixes fixed in `config/urls.py`): `auth/`, `rbac/`,
  `admin/`, `academics/`, `delivery/`, `assessment/`, `records/`, `audit/`, `privacy/`.
* JSON only (requests); responses JSON except CSV exports. Trailing slashes on all paths.
* IDs are UUID strings. Datetimes ISO-8601 UTC. Scores are strings with 2 decimals (DRF Decimal).
* Pagination: `{count, next, previous, results}`; `?page=`, `?page_size=` (≤100).
* Strict input (D31): unknown body keys, unknown or repeated query parameters (views declare
  `allowed_query_params`; list views also take `page`/`page_size`) and invalid enum values answer 400
  `validation_error`; path variables are typed (`uuid` or an enum regex), so a bad one is 404.
* Attempt limiter (D30): login, MFA login, password reset and reset confirm answer 429 `rate_limited`
  with `Retry-After` (audit `auth.backoff`).
* Errors: `{"error": {"code", "message", "request_id", "fields"?}}`. Codes used so far:
  `validation_error, not_authenticated, permission_denied, mfa_required, not_found,
  method_not_allowed, unsupported_media_type, rate_limited, csrf_failed, payload_too_large,
  server_error, conflict, invalid_credentials, sod_violation, published_immutable, quiz_time_expired,
  two_person_required`. WP4 adds `precondition_failed` (412) and `precondition_required` (428). WP3 adds (all 401 unless noted): `token_expired, token_invalid, token_revoked,
  session_required, token_session_mismatch, session_drift, no_session, refresh_invalid, refresh_reuse`;
  API CSRF failures are 403 `csrf_failed` (`core.authentication.CsrfFailed`).
* Status codes: 200/201/204; 400 validation; 401 no session or bad/expired token; 403 permission/CSRF/MFA; 404 not
  found or out of scope; 409 workflow conflict; 412 `If-Match` mismatch; 413; 415; 428 `If-Match` missing; 429.
* Throttle scopes: `auth` 10/min, `export` 10/hour, `refresh` 30/min, `message` 20/min, `upload` 20/hour,
  `verify` 30/hour (public transcript verification, per network prefix).

### 6.3 Tests

* pytest-django. Shared fixtures in `backend/conftest.py`: `world` (synthetic university: see
  `apps/core/demo.py`), `api_client`, `csrf_client`, `client_for(user)` (logs in through the real
  session policy), `postgres_only`.
* Audit entries are visible immediately in tests (single DB connection).
* Every endpoint needs at least: anonymous → 401; wrong role → 403; out-of-scope object → 404;
  happy path; each business rule's negative case. Put tests in `apps/<app>/tests/test_api_<area>.py`.
* Cross-package security regressions live in `apps/core/tests/test_cross_package_security.py`.

---------------------------------------------------------------------------------------------------

## 7. Data model (implemented; FROZEN)

Authoritative definitions: `apps/*/models.py`. Every table: `created_at`, `updated_at`
(TIMESTAMPTZ). PKs UUIDv4 except `audit_logs.id` BIGSERIAL and `role_permissions` (composite PK).
FKs to users use `ON DELETE PROTECT` (users are soft-deleted / anonymised, never removed).

| Table (app) | Columns | Constraints |
|---|---|---|
| users (accounts) | id, email, password_hash, full_name, status, mfa_enabled, failed_logins, locked_until, last_login_at | email unique + lower(email) unique; status ∈ ACTIVE/LOCKED/SUSPENDED/DELETED; failed_logins ≥ 0 |
| user_profiles | user_id (PK/FK), national_id_enc, phone_enc, date_of_birth_enc, address_enc | all BYTEA AES-256-GCM |
| mfa_factors | id, user_id, type, secret_enc, credential_id | type ∈ TOTP/WEBAUTHN; credential_id unique when set; WEBAUTHN needs credential_id. `secret_enc` = TOTP base32, or JSON `{"public_key","sign_count","transports"}` for WebAuthn |
| sessions (the token family) | id, user_id, session_key_hash, device_hash, ua_family, ip, expires_at, last_refreshed_at, revoked_at, revoke_reason | hash unique; `revoke_reason` CHECK "" or a `RevokeReason` value |
| refresh_tokens | id, session_id, token_hash, generation, used_at, access_jti, access_expires_at | token_hash unique; (session, generation) unique; `used_at` NULL = current token |
| mfa_recovery_codes | id, user_id, code_hash, used_at | Argon2id hash (m=19456, t=2, p=1), never the code; (user, used_at) index |
| password_resets | id, user_id, token_hash, expires_at, used_at | hash unique |
| consents | id, user_id, purpose, granted_at, withdrawn_at | one active per purpose; withdrawn ≥ granted |
| roles (rbac) | id, code, name, is_system | code unique ∈ 6 codes |
| permissions | id, code, resource, action | code unique |
| role_permissions | role_id, permission_id | composite PK |
| user_roles | id, user_id, role_id, scope_type, scope_id, granted_by, valid_from, valid_to | granted_by ≠ user_id; UNIVERSITY ⇔ scope_id NULL; valid_to > valid_from |
| faculties (academics) | id, name, dean_user_id | name unique |
| departments | id, faculty_id, name, head_user_id | (faculty, name) unique |
| programmes | id, department_id, name, level, credits | credits > 0; level enum |
| terms | id, name, start_date, end_date, is_current | end > start; at most one current |
| courses | id, department_id, code, title, credits | code unique; credits > 0 |
| course_offerings | id, course_id, term_id, section, coordinator_id, status | (course, term, section) unique; status ∈ DRAFT/OPEN/CLOSED/ARCHIVED |
| enrolments | id, user_id, offering_id, role_in_course, status, enrolled_at | (user, offering) unique; enums |
| modules (delivery) | id, offering_id, title, order_index, published | |
| content_items | id, module_id, type, title, body_html_sanitised, url | type ∈ PAGE/VIDEO/LINK; url required unless PAGE |
| announcements | id, offering_id (NULL = public), author_id, body_sanitised | |
| forum_posts | id, offering_id, author_id, body_sanitised | |
| messages | id, author_id, recipient_id, body_sanitised | author ≠ recipient; **RLS** (SELECT/INSERT only) |
| attendance | id, offering_id, user_id, session_date, status | (offering, user, date) unique; status enum |
| assignments (assessment) | id, offering_id, title, instructions, due_at, max_score, rubric (E5, JSONB) | max_score > 0; rubric points sum to max_score (API) |
| submissions | id, assignment_id, student_id, answer_html_sanitised, submitted_at, is_late, similarity_score | (assignment, student) unique; similarity 0–100; **RLS** |
| submission_files | id, assignment_id, student_id, original_filename, extension, content_type, size_bytes, sha256, storage_name (UUIDv4, unique), received_at, is_late, scan_status, scan_signature, scanned_at, scan_attempts | extension ∈ pdf/docx/zip; 0 < size ≤ 10 MiB; scan_status ∈ PENDING/CLEAN/INFECTED; **RLS** (owner or `submission.view`; owner-only INSERT, born PENDING; owner-only UPDATE limited by the `submission_files_guard` trigger; no DELETE); rows never deleted by the app |
| quizzes | id, offering_id, title, time_limit | time_limit > 0 (minutes) |
| questions | id, quiz_id, type, body, options (E3), answer_key_enc | type enum; MCQ needs options |
| quiz_attempts | id, quiz_id, student_id, started_at, answers_json, score, submitted_at (E4) | (quiz, student) unique; score ≥ 0; **RLS** |
| grades | id, enrolment_id, assessment_type, assessment_id, score, status, graded_by, approved_by, rubric_scores (E5, JSONB), version (D35) | approved_by ≠ graded_by; APPROVED/PUBLISHED need approver; score ≥ 0; (enrolment, type, assessment) unique |
| grade_history | id, grade_id, old_score, new_score, changed_by, reason_enc (BYTEA, encrypted), changed_at | reason_enc NOT NULL; **insert-only** |
| grade_change_requests (E1) | id, grade_id, kind, requested_by, reason_enc, proposed_score, status, decided_by, decided_at, decision_note_enc (BYTEA, encrypted, NULL when empty) | decided_by ≠ requested_by; OPEN ⇔ decided_by NULL; reason_enc NOT NULL |
| issued_transcripts (records) | id, student_id, payload (canonical JSON text, the signed bytes), sha256, signature (base64url), kid, issued_at, revoked_at | student FK PROTECT; rows are never edited except `revoked_at` |
| audit_logs (audit) | id, ts, actor_id, actor_role, action, object_type, object_id, ip, outcome, prev_hash, hash | outcome enum; hash unique; **insert-only** |
| data_subject_requests (E2, privacy) | id, user_id, type, status, details, handled_by, completed_at, handler_note | handled_by ≠ user_id; enums |

Schema changes: only via the architect. A builder who needs one stops and reports
`ESCALATE: schema change needed — <table/column/why>`.

---------------------------------------------------------------------------------------------------

## 8. Per-app API specification

Notation: `METHOD path` — permission — scope/business rules. Paths are relative to the app prefix.
"SELF" = `IsActiveUser`, acts on `request.user` only. "PUBLIC" = `AllowAny` (still CSRF-checked on
writes, still throttled).

### 8.1 accounts — `/api/v1/auth/` (WP1)

Foundation already provides: models, `SessionPolicyMiddleware`, `services/sessions.py`
(`start_session`, `end_session`, `revoke_user_sessions`, `current_session_id`), validators,
`rbac.services.describe_access`.

| Endpoint | Access | Rules |
|---|---|---|
| `POST login/` | PUBLIC, throttle `auth` | Body `{email, password, turnstile_token?}`. Unknown email → run a dummy `check_password` (timing parity) → 400 `invalid_credentials`. Wrong password, locked (`locked_until > now`), non-ACTIVE → same 400 `invalid_credentials` message. Failure: `failed_logins += 1` and record the window start in cache `login_fail_window:<user_id>` (TTL 15 min); at ≥ `LOGIN_CAPTCHA_THRESHOLD` (3) require a valid Turnstile token (verify server-side at `https://challenges.cloudflare.com/turnstile/v0/siteverify`, fixed URL, requiring `success: true` and a hostname in `TURNSTILE_EXPECTED_HOSTNAMES`; CAPTCHA applies **iff `settings.TURNSTILE_ENABLED`** — never infer "disabled" from an empty secret; when enabled and Cloudflare is unreachable, fail closed); at ≥ 5 within 15 min set `locked_until = now + 15 min`. Audit `auth.login` DENIED/SUCCESS. Success with an MFA factor: store pre-auth `{"uid", "at"}` in session key `_sl_preauth` (TTL `MFA_PREAUTH_TTL_SECONDS`), `cycle_key()`, respond `{"mfa_required": true, "methods": [...]}`; no login yet. Success without factors: `start_session()`, reset counters, respond `{"mfa_required": false, "mfa_enrolment_required": <bool>, "access_token", "token_type": "Bearer", "expires_in"}` and set the refresh cookie (WP3); the flag is true for a staff account while `MFA_REQUIRED_FOR_STAFF`, and that session is **enrolment-only** (see below). Response includes `captcha_required` when applicable. |
| `POST login/mfa/totp/` | PUBLIC (needs valid `_sl_preauth`), throttle `auth` | `{code}`; `pyotp.TOTP(secret).verify(code, valid_window=1)`; reject reuse of the same time-step (cache `totp_used:<factor_id>:<step>`). 5 wrong codes → drop pre-auth. On success `start_session()`. Audit `auth.mfa`. |
| `POST login/mfa/webauthn/options/`, `POST login/mfa/webauthn/verify/` | PUBLIC (pre-auth) | py_webauthn authentication ceremony; challenge in session; `rp_id=WEBAUTHN_RP_ID`, `expected_origin=FRONTEND_ORIGIN`; update `sign_count`, reject counter regression. |
| `POST login/mfa/recovery/` | PUBLIC (pre-auth), throttle `auth` | WP4, D37: `{code}`; attempt limiter as the other second steps; `normalise` (malformed counts as a failure) then single-use `consume`; failure through the same path as a wrong TOTP (5 drop the pre-auth state); success marks the session MFA-verified (D26) and issues tokens. Audit `auth.mfa.recovery`; e-mail notice `recovery_code_used` (never the code). `login/` lists `"recovery"` in `methods` while codes remain. |
| `POST refresh/` | PUBLIC (needs the session cookie and the refresh cookie), CSRF, throttle `refresh` (30/min, per session key) plus the attempt limiter (only invalid cookies count) | WP3, D32: rotate the refresh token; 200 `{access_token, token_type, expires_in}` and a new cookie. 401 `no_session` (not counted), `refresh_invalid`, `refresh_reuse` (family revoked, SIEM alert), `session_drift`; 429 `rate_limited`. |
| `POST logout/` | SELF, enrolment | `end_session(LOGOUT)`; clear the refresh cookie; audit `auth.logout`. 204. |
| `GET me/` | SELF, enrolment | `{id, email, full_name, mfa_enabled, mfa_enrolment_required, roles, permissions}` = user fields + `describe_access(user)`; no profile PII. Contract used by the SPA (`frontend/src/lib/types.ts: Me`). |
| `GET me/profile/`, `PATCH me/profile/` | SELF | Own profile: phone, address editable; national_id shown masked (last 4 only); date_of_birth read-only. |
| `POST password/change/` | SELF, enrolment, throttle `auth` | `{current_password, new_password}`; validate; set; `revoke_user_sessions(except current)`; `update_session_auth_hash`; email notice; audit. |
| `POST password/reset/` | PUBLIC, throttle `auth` | `{email}` → always 202 `{}`. If ACTIVE user: invalidate unused tokens, `token = secrets.token_urlsafe(32)`, store SHA-256, expires 15 min, email `FRONTEND_ORIGIN/password/reset#token=<token>` (fragment: never sent to servers/logs). |
| `POST password/reset/confirm/` | PUBLIC, throttle `auth` | `{token, new_password}`; single use; set password; `used_at`; revoke all sessions; clear lockout; email notice; audit. |
| `GET sessions/` | SELF, enrolment | Own active sessions `{id, ip, ua_family, created_at, last_refreshed_at, expires_at, current}` (never `device_hash`). |
| `DELETE sessions/{id}/` | SELF, enrolment | Own only (404 otherwise); `revoke_sessions(USER)`; if current → logout and clear the refresh cookie. |
| `POST sessions/revoke-others/` | SELF, enrolment | |
| `GET mfa/factors/` | SELF, enrolment | `{id, type, created_at}` only. |
| `POST mfa/totp/setup/` | SELF, enrolment | Generate secret, keep it in session until confirmed, return `{otpauth_uri, secret}` once. |
| `POST mfa/enrolment-code/` | SELF, enrolment, throttle `auth` | D26: session not MFA-verified → 202 `{}` and a single-use enrolment code is e-mailed (minted in the Celery task; 1/min, 5/h per account); otherwise 409. Audit. |
| `POST mfa/totp/confirm/` | SELF, enrolment | `{code, password, enrolment_code?}` (step-up; `enrolment_code` required when the session has not passed a second factor, D26) → create factor, `mfa_enabled=True`, revoke other sessions, email, audit. |
| `POST mfa/webauthn/register/options/`, `…/verify/` | SELF, enrolment | Registration ceremony; store credential. Verify takes `{credential, password, enrolment_code?}` (D26 as above). |
| `GET mfa/recovery-codes/` | SELF | `{remaining, generated_at}`. |
| `POST mfa/recovery-codes/` | SELF, throttle `auth` | `{password}` step-up; MFA-enabled accounts only (409 otherwise). Replaces all codes and returns `{codes: [10]}` exactly once. Audit `mfa.recovery_codes.generate`; notice e-mail `recovery_codes_generated` (never the codes). |
| `DELETE mfa/factors/{id}/` | SELF | Requires `{password}` re-auth; staff cannot remove their last factor; audit. |

**Enrolment-only session (`MFA_REQUIRED_FOR_STAFF`).** A staff account (any active non-STUDENT
grant) without an MFA factor that signs in with its password gets a session, but it can do nothing
except enrol a factor. `IsActiveUser` applies the same gate as `ScopedPermission`: it audits
`authz.denied.mfa_required` and answers 403 `mfa_required` on every endpoint, SELF ones included
(profile, messages and contacts, consents, data-subject requests, data export, reference reads),
unless the view sets `mfa_enrolment_allowed = True`. That opt-out is set only on the endpoints marked
"enrolment" above, which are exactly what the SPA's `/account/security` page needs: `logout/`,
`me/`, `password/change/`, `sessions/` (list, delete, revoke-others), `mfa/factors/` (list),
`mfa/enrolment-code/`, `mfa/totp/setup|confirm/` and `mfa/webauthn/register/options|verify/`.
`ScopedPermission` has no opt-out. PUBLIC (`AllowAny`) endpoints are unaffected. Confirming the first
factor (with the password and the e-mailed enrolment code, D26) sets `mfa_enabled`, marks the session
MFA-verified, lifts the gate for the current session and makes later sign-ins
require the second factor. The SPA sends an `mfa_enrolment_required` session to `/account/security`
after login and from every private route (`RequireAccess`); this is UX only, the API enforces it.

Also: Celery task `send_security_email(user_id, kind)` for new-device login (IP not among the
user's last 10 sessions), password and MFA changes. Never email codes or tokens other than the reset link and the MFA enrolment code (D26).

### 8.2 rbac — `/api/v1/rbac/` and administration — `/api/v1/admin/` (WP2)

| Endpoint | Permission | Rules |
|---|---|---|
| `GET rbac/roles/` | role.view | roles with their permission codes (from DB). |
| `GET rbac/grants/` | role.view | UNIVERSITY holders: all. HOD (DEPARTMENT/FACULTY scope): grants whose scope lies in their departments (DEPARTMENT grants for those depts + COURSE grants for offerings in them). Filters `?user=&role=&active=true`. Implement the HOD filter explicitly (UserRole has no `rbac` paths). |
| `POST rbac/grants/` | role.grant or instructor.assign | `{user_id, role, scope_type, scope_id, valid_to?}` → `rbac.services.grant_role(granted_by=request.user, via_permission=…)`. role SYSADMIN → 409 `two_person_required`. INSTRUCTOR at COURSE: default `valid_to` = end of the offering's term (23:59:59 UTC); 409 if the user is a student of that offering; creates/reactivates the INSTRUCTOR roster mirror (D5, D20). |
| `POST rbac/grants/{id}/revoke/` | role.revoke (or instructor.assign for COURSE INSTRUCTOR grants in scope) | `revoke_grant()`; withdraws the roster mirror when the last COURSE INSTRUCTOR grant ends; cannot revoke the last active SYSADMIN grant (409). |
| `GET rbac/access-review/` | role.review | Active grants in scope with last review (latest `role.review.confirm` audit row for the grant). |
| `POST rbac/access-review/{grant_id}/confirm/`, `…/revoke/` | role.review (+ role.revoke / instructor.assign for revoke) | Audit `role.review.confirm` / revoke. Nobody confirms their own grant. |
| `GET admin/users/` | user.view | `?q=` (email/name icontains), `?status=`; fields id, email, full_name, status, mfa_enabled, last_login_at, created_at. |
| `GET admin/users/lookup/?q=` | user.lookup | ≥ 3 chars, ≤ 20 results, `{id, full_name, email}`, ACTIVE users only. |
| `POST admin/users/` | user.create | `{email, full_name}` → unusable password, STUDENT grant via `grant_role(granted_by=request.user)`, password-set email (reset-token flow). Audit. |
| `PATCH admin/users/{id}/` | user.update | `{full_name?, status?}`; only accounts whose roles the actor could grant; cannot change own status; SUSPENDED/LOCKED/DELETED → `revoke_user_sessions`; audit `user.status`. |
| `GET/PATCH admin/users/{id}/profile/` | profile.view_sensitive (+ user.update for PATCH) | Decrypted profile; **every read audited** `profile.view_sensitive`; PATCH only for accounts whose roles the actor could grant (D20 review finding F2). |
| `GET admin/system/` | system.view_settings | Non-secret: version, environment, DEBUG (false), HIBP on/off, session limits, throttle rates, active encryption key id (never key material), DB vendor, unapplied migrations count. |
| mgmt cmd `grant_sysadmin --user EMAIL --approver1 EMAIL --approver2 EMAIL` | server console (VPN) | Two distinct existing SYSADMINs, both re-enter passwords; neither is the grantee; audit `role.grant.sysadmin` + `logger.critical` alert event `breakglass.grant`. File: `apps/administration/management/commands/grant_sysadmin.py`. |

### 8.3 academics — `/api/v1/academics/` (WP3)

| Endpoint | Permission | Rules |
|---|---|---|
| `GET public/catalogue/` | PUBLIC | OPEN offerings: course code/title/credits, department, term, section. No personal data. |
| `GET faculties/ departments/ programmes/ terms/ courses/` (+ `{id}/`) | SELF (reference data) | Read-only lists for any signed-in user. |
| `POST/PATCH` on the above | faculty/department/programme/term/course.manage | Target scope: faculty → UNIVERSITY; department/programme/course → the parent faculty/department (`require(user, perm, target)`), so a FACULTY-scoped registrar manages only their faculty. Parents are immutable on PATCH. No DELETE (PROTECT FKs); use status/rename. |
| `POST terms/{id}/make-current/` | term.manage | Unset others and set this one in one transaction. |
| `GET offerings/` | offering.view or offering.manage | Scoped list; filters `?term=&course=&status=`. |
| `POST offerings/`, `PATCH offerings/{id}/` | offering.manage | Status transitions DRAFT→OPEN→CLOSED→ARCHIVED; CLOSED→OPEN allowed; others 409. The transition is validated on a `select_for_update` row lock. |
| `GET offerings/{id}/enrolments/` | enrolment.view | Scoped roster. |
| `POST offerings/{id}/enrolments/` | enrolment.manage | `{user_id}`; user must hold an active STUDENT grant; offering DRAFT/OPEN; idempotent (existing WITHDRAWN → ACTIVE); concurrent duplicates → 409. |
| `PATCH enrolments/{id}/` | enrolment.manage | `{status: WITHDRAWN|COMPLETED}`. |
| `GET my/enrolments/` | enrolment.view_own | Own enrolments with offering, course, term. |
| `GET offerings/{id}/instructors/` | instructor.assign or offering.view | Active INSTRUCTOR COURSE grants for the offering. |
| `POST offerings/{id}/instructors/` | instructor.assign (HOD) or role.grant (REGISTRAR) | `{user_id}` → one transaction: `grant_role(INSTRUCTOR, COURSE, offering, valid_to=end of term, via_permission=<the one held at target>)` + enrolment (role_in_course INSTRUCTOR, ACTIVE). |
| `DELETE offerings/{id}/instructors/{user_id}/` | same | `revoke_grant` + enrolment → WITHDRAWN. |

Put the assignment logic in `apps/academics/services.py` (`assign_instructor`, `unassign_instructor`).

### 8.4 delivery — `/api/v1/delivery/` (WP4)

| Endpoint | Permission | Rules |
|---|---|---|
| `GET public/announcements/` | PUBLIC | `offering IS NULL`, newest first. |
| `POST/PATCH/DELETE announcements/public/…` | announcement.manage_public | author = request.user. Audit. |
| `GET offerings/{oid}/modules/` | content.view, content.view_enrolled | Students: `published=True` only, items included; staff: all. |
| `POST offerings/{oid}/modules/`, `PATCH/DELETE modules/{id}/` | content.manage | DELETE only if no items (409). |
| `GET/POST modules/{mid}/items/`, `PATCH/DELETE items/{id}/` | content.view(_enrolled) / content.manage | VIDEO: `https` and host ∈ `VIDEO_EMBED_ALLOWED_HOSTS` (exact match), else 400. LINK: http/https only. PAGE: body via `SanitisedHTMLField`. Never fetch URLs. |
| `GET offerings/{oid}/announcements/` | announcement.view, announcement.view_enrolled | |
| `POST offerings/{oid}/announcements/`, `PATCH/DELETE announcements/{id}/` | announcement.manage | |
| `GET offerings/{oid}/forum/` | forum.view, forum.view_enrolled | Oldest first, paginated. |
| `POST offerings/{oid}/forum/` | forum.post, forum.post_enrolled; throttle `message` | Students: ACTIVE enrolment and offering OPEN. Max 10 000 chars. |
| `DELETE forum/{id}/` | forum.moderate (or author within 15 min) | Audit moderation. |
| `GET messages/?box=inbox|sent` | SELF | Filter author/recipient = me (RLS also enforces). |
| `POST messages/` | message.send; throttle `message` | `{recipient_id, body}`; allowed iff sender and recipient share an offering where both have ACTIVE enrolments (any role_in_course), or the sender holds HOD/REGISTRAR. Else 403 (identical for unknown recipients: no account oracle). Max 5 000 chars. |
| `GET offerings/{oid}/attendance/` | attendance.view, attendance.view_own | `?session_date=`. |
| `POST offerings/{oid}/attendance/` | attendance.manage | Bulk `{session_date, records:[{user_id, status}]}`; users must be ACTIVE STUDENT enrolments; never the caller (D20); date ≤ today; upsert on (offering, user, date). |

### 8.5 assessment — `/api/v1/assessment/` (WP5)

| Endpoint | Permission | Rules |
|---|---|---|
| `GET/POST offerings/{oid}/assignments/`, `GET/PATCH/DELETE assignments/{id}/` | assignment.view(_enrolled) / assignment.manage | DELETE only without submissions. Optional `rubric` (D19); `max_score`/`rubric` frozen once grades exist (409). |
| `GET assignments/{id}/submission/` | submission.view_own | Own submission or 404. |
| `PUT assignments/{id}/submission/` | submission.create_own | `{answer_html}`. ACTIVE enrolment and offering OPEN. `submitted_at = now()`, `is_late = now() > due_at`. Resubmission allowed until `due_at`; after the deadline only a first (late) submission is accepted; locked (409) once any grade exists for (enrolment, ASSIGNMENT, id). Max 200 000 chars after sanitising. |
| `GET assignments/{id}/submissions/` | submission.view | Scoped. |
| `POST assignments/{id}/files/` | submission.create_own | Multipart with exactly one part `file` and no other fields. ACTIVE enrolment, offering OPEN, no grade (409), at most 5 files per assignment (409), after `due_at` only a first file (409; `is_late = true`). Extension allowlist pdf/docx/zip, declared MIME, magic bytes, structure checks (no macros, no PDF active content, zip limits), 10 MiB cap, throttle `upload` 20/hour. Stored as a UUID name outside the web root; answers 201 with the receipt (`sha256`, server `received_at`, `scan_status` PENDING). A Celery task scans it with clamd; only a CLEAN file can be downloaded (D34). |
| `GET assignments/{id}/files/mine/` | submission.view_own | Own files for the assignment, newest first (receipt shape). |
| `GET assignments/{id}/files/` | submission.view | Scoped, paginated; receipt plus `student {id, full_name}`. |
| `GET submission-files/{id}/`, `GET submission-files/{id}/download/` | submission.view, submission.view_own | Scoped (D25; out of scope is 404). Download: 409 `file_not_available` unless CLEAN **and** the file is in `clean/` (only the scan worker moves it there; a CLEAN row without it is audited DENIED with the security event `upload.clean_without_file`); otherwise an attachment (`submission-<id>.<ext>`) with `nosniff`, `Content-Security-Policy: default-src 'none'; sandbox` and `Cross-Origin-Resource-Policy: same-origin`. No PUT, PATCH or DELETE exists (405). Audit `submission_file.upload`, `.scan_clean`, `.quarantine`, `.download`. |
| Celery `compute_similarity(assignment_id)` | – | Word 5-gram Jaccard vs. other submissions of the same assignment, store max × 100; run inside `rls_user(<instructor id who triggered>)`. Optional. |
| `GET/POST offerings/{oid}/quizzes/`, `PATCH quizzes/{id}/` | quiz.view(_enrolled) / quiz.manage | |
| `GET/POST quizzes/{id}/questions/`, `PATCH/DELETE questions/{id}/` | quiz.view / quiz.manage | `answer_key` write-only (D12); GET returns `has_answer_key`. Students never call this endpoint. Edits blocked (409) once any attempt exists. |
| `POST quizzes/{id}/attempt/` | quiz.attempt_own | Start: ACTIVE enrolment, offering OPEN, no existing attempt (409). Returns questions `{id, type, body, options}` and `deadline = started_at + time_limit`. |
| `PATCH quizzes/{id}/attempt/` | quiz.attempt_own | `{answers: {question_id: value}}` merge; only if not submitted and `now ≤ deadline`. |
| `POST quizzes/{id}/attempt/submit/` | quiz.attempt_own | Sets `submitted_at`. Answers in the body are accepted only while `now ≤ deadline`; inside the `QUIZ_SUBMIT_GRACE_SECONDS` window the submit succeeds with the answers saved before the deadline; after the grace window → 409 `quiz_time_expired` (saved answers are marked). Auto-mark MCQ/TRUE_FALSE/SHORT; with ESSAY questions `score` stays NULL until marked. Score = % of questions correct (equal weights), 2 dp. |
| `GET quizzes/{id}/attempt/` | quiz_attempt.view_own | Own attempt, score after submit; never keys. |
| `GET quizzes/{id}/attempts/`, `POST attempts/{id}/mark/` | quiz_attempt.view / quiz_attempt.grade | Mark `{question_id: 0|1}` for SHORT/ESSAY, recompute score; never your own attempt (D20). |
| `GET offerings/{oid}/grades/` | grade.view | Scoped gradebook. |
| `POST offerings/{oid}/grades/` | grade.enter | `{enrolment_id, assessment_type, assessment_id, score?, rubric_scores?}`; enrolment ACTIVE STUDENT in this offering and not the caller's own (D20); assessment belongs to the offering; score ≤ assignment.max_score (ASSIGNMENT) or ≤ 100 (QUIZ, FINAL); with `rubric_scores` the server derives `score` (D19). `graded_by = request.user`, status DRAFT; grade_history row (old NULL, reason "initial entry"). |
| `GET grades/{id}/` | grade.view | WP4, D35: the grade (staff shape, with `version`) and header `ETag: "<version>"`. Same scope rules as the gradebook. |
| `PATCH grades/{id}/` | grade.enter | `{score? | rubric_scores?, reason}` DRAFT only (409 otherwise); **requires `If-Match: "<version>"`** (D35: 428 missing or `*`, 412 weak/malformed/stale); grade_history row; audit. The response carries the new `ETag`. Every grade write (edit, submit, approve, return, publish, decided change request) increments `version`. |
| `POST grades/{id}/submit/` | grade.enter | DRAFT → SUBMITTED. |
| `POST grades/{id}/approve/` | grade.approve | SUBMITTED → APPROVED; `approved_by = request.user`; if `request.user == graded_by` → 403 `sod_violation` (DB CHECK is the backstop). |
| `POST grades/{id}/return/` | grade.approve | SUBMITTED → DRAFT, `{reason}` required; audit. |
| `POST grades/{id}/publish/` | grade.publish | APPROVED → PUBLISHED. |
| `POST offerings/{oid}/grades/bulk/{submit|approve|publish}/` | as above | `{ids: [...]}`; all-or-nothing transaction; each id must be in scope. |
| `GET my/grades/` | grade.view_own | **status = PUBLISHED only** (mandatory test). |
| `GET grades/{id}/history/` | grade_history.view | |
| `POST grade-requests/` | grade_request.create_own (APPEAL) / grade_request.create (CORRECTION) | Grade must be PUBLISHED. APPEAL: own grade, within `GRADE_APPEAL_WINDOW_DAYS` of publication (`grades.updated_at` at publish), one OPEN appeal per grade. CORRECTION: `proposed_score` required, grade in requester's scope, never the requester's own grade. `requested_by = request.user`. |
| `GET grade-requests/` | grade_request.view, grade_request.view_own | Scoped. |
| `POST grade-requests/{id}/decide/` | grade_request.decide | `{decision: APPROVED|REJECTED, note, final_score?}`; decider ≠ requester, ≠ the grade's `graded_by`, ≠ the grade's student (403 `sod_violation`). APPROVED: in one transaction update `grades.score` (clears `rubric_scores`), insert grade_history (`reason` = request reason + " / " + note, `changed_by` = decider), set request fields, audit `grade.change`. Status of the grade stays PUBLISHED. |

PUBLISHED grades are never changed by PATCH (409 `published_immutable`).

### 8.6 records — `/api/v1/records/` (WP6)

| Endpoint | Permission | Rules |
|---|---|---|
| `GET my/transcript/` | transcript.view_own | PUBLISHED FINAL grades over all own enrolments (ACTIVE or COMPLETED): course code/title/credits, term, score; total credits passed (score ≥ `PASS_MARK`). JSON (with a print stylesheet). |
| `GET my/transcript/csv/` | transcript.view_own; throttle `export` | WP4: CSV `term,course_code,course_title,credits,score,passed`, formula injection neutralised; attachment `transcript-YYYYMMDD.csv`. Audit `transcript.export` (`object_type=transcript.csv`, `object_id` = user id). No user parameter exists. |
| `GET my/transcript/pdf/` | transcript.view_own; throttle `export` | WP4, D36: issues and Ed25519-signs a new transcript (`issued_transcripts` row) and returns an A4 PDF (fpdf2, DejaVu fonts, QR code to `FRONTEND_ORIGIN/verify-transcript#id=..&h=..`); attachment `transcript-YYYYMMDD.pdf`. Audit `transcript.export` (`object_type=transcript.pdf`, `object_id` = transcript id). |
| `POST transcripts/verify/` | PUBLIC (reviewed `AllowAny` exception, CSRF enforced), throttle `verify` 30/hour | WP4, D36: `{transcript_id: uuid, sha256: 64 lowercase hex}`; always 200. `{valid: true, transcript_id, issuer, issued_at, student_id, student_name, pass_mark, rows: [{term, course_code, course_title, credits, score, passed}], credits_passed, kid}` (the signed content, so the reader compares every line with the document) when the row exists, is not revoked, the hash matches (constant time) and the signature verifies; otherwise `{valid: false}`. Throttle keyed on the network prefix (IPv4 as-is, IPv6 /64). Audit `transcript.verify` (SUCCESS always; DENIED at most once per network prefix per minute). |
| `GET transcripts/public-keys/` | PUBLIC | WP4: `{keys: [JWK]}` of the current transcript key plus any retired keys in `TRANSCRIPT_PREVIOUS_PUBLIC_KEYS` (never the JWT key). |
| `GET transcripts/{user_id}/` | transcript.view | Rows limited by `scope_filter(user, Enrolment…, "transcript.view")` (HOD sees only their departments' courses). Every access audited `transcript.view` (FERPA disclosure log). |
| `GET my/certificates/` | certificate.view_own | One per COMPLETED enrolment with PUBLISHED FINAL ≥ `PASS_MARK`: `{course, term, issued_to, verification_code}`; code = first 16 hex of HMAC-SHA256(SECRET_KEY, enrolment_id). |
| `GET certificates/{user_id}/` | certificate.view | Audited. |
| `GET reports/progress/` | report.view | Per offering in scope: enrolled count, submission rate, mean PUBLISHED grade, attendance rate. Aggregates only; hide means for cohorts < 5. |
| `POST reports/export/` | report.export; throttle `export` | `{report: "progress"|"grades", offering_id?}` → `text/csv` body. Neutralise CSV injection (prefix `'` to cells starting with `= + - @ \t \r`). Audit `report.export` with row count in `object_id`; above `EXPORT_MASS_ROW_THRESHOLD` log `logger.warning(..., extra={"event": "export.mass"})` for the SIEM alert. |

### 8.7 privacy — `/api/v1/privacy/` (WP6)

| Endpoint | Permission | Rules |
|---|---|---|
| `GET consents/`, `POST consents/` `{purpose}`, `POST consents/{purpose}/withdraw/` | SELF | Grant creates a row (`granted_at=now`); withdraw sets `withdrawn_at`. Audit. |
| `GET dsr/`, `POST dsr/` `{type, details}` | SELF | Max 3 OPEN requests. The subject sees `handler_note`. |
| `GET dsr/manage/` | dsr.view | All requests, filters. |
| `POST dsr/{id}/process/` | dsr.process | `{status, note}`; `handled_by = request.user` (≠ subject, DB CHECK); `note` stored in `handler_note`. ERASURE + COMPLETED runs `anonymise_user()`: email `deleted+<uuid>@invalid`, full_name "Deleted user", status DELETED, unusable password, delete profile + MFA factors, revoke grants and sessions, withdraw consents; academic records kept (legal retention, anonymised after `RETENTION_YEARS` (default 6) by the daily `privacy.retention_anonymise` job / `manage.py apply_retention`). Refused (409) for the last active SYSADMIN. Audit. |
| `GET export/` | SELF; throttle `export` | JSON of own data: account, own profile (decrypted), consents, enrolments, PUBLISHED grades, own submissions, own attempts (no keys), own messages, sessions. Audit `data.export`. |

### 8.8 audit — `/api/v1/audit/` (WP6; models/services FROZEN)

| Endpoint | Permission | Rules |
|---|---|---|
| `GET logs/` | audit.view | Filters `actor, action (prefix), outcome, object_type, object_id, from, to`; ordered `-id`; paginated. Each query audited `audit.search`. Read-only (no write routes). |
| `GET security-events/` | audit.view | `outcome IN (DENIED, ERROR)` or action starts with `auth.`. |
| `GET dashboard/` | audit.view | WP4, D38: `?hours=1|24|168` (default 24, else 400). Failed sign-ins (total, lockouts, hourly buckets, spike flag), active sessions, access denials (top 5 actions), token events, upload scan counts (via the SECURITY DEFINER function on Postgres), backup status (dump, restore test). Aggregates only. Audited `audit.dashboard.view`. |
| `POST verify/` | audit.verify | `verify_chain()` → `{ok, first_bad_id, rows_checked}`; audited. |

---------------------------------------------------------------------------------------------------

## 9. Frontend specification

### 9.1 Conventions (FROZEN foundation, all WPs)

* **HTTP**: only `src/lib/api.ts` (`api.get/post/put/patch/delete`, plus `apiUpload` / `apiDownload`). Cookie
  session, CSRF token and the short-lived access token (D32, sent as a bearer) in module memory,
  `credentials: 'same-origin'`, absolute URLs rejected. A 401 triggers one silent refresh and one retry. After login or logout call
  `resetCsrfToken()` then `auth.refresh()`.
* **No tokens or personal data in localStorage/sessionStorage** (ESLint error). The access token lives in memory only; the refresh token is an HttpOnly cookie script cannot read.
* **No raw HTML** (`dangerouslySetInnerHTML`, `innerHTML`, `insertAdjacentHTML`, `document.write`
  are ESLint errors). Rich text → `<SafeHtml html={...} />`. Videos → `<VideoEmbed url title />`.
  Plain-text fields render as `{text}`. Links from data are rendered only after an http(s) check.
* **Forms**: React Hook Form + Zod (`zodResolver`). Mirror server limits; show server
  `ApiError.fields` next to inputs; show `<ErrorBanner error={err} />` (includes request ID).
* **Auth state**: `useAuth()` → `{status, me, refresh, logout, hasRole, hasAnyRole, hasPermission, hasAnyPermission}`.
  Guards are UX only.
* **UI kit** (`src/components/ui.tsx`): `Button, TextField, TextArea, Spinner, ErrorBanner,
  PageHeader, EmptyState, Card, DataTable`. Data hook: `useApiGet<T>(path, {query})`.
* **Accessibility (WCAG 2.2 AA)**: labelled inputs, keyboard reachable controls, visible focus,
  `role="alert"` for errors, table captions.
* **Registration**: each feature exports `feature: FeatureModule` from
  `src/features/<name>/routes.tsx` with `routes` (`path`, `element`, `access`) and `nav` items.
  `access` = `'public' | 'authenticated' | {anyRole?, anyPermission?}`. Paths must be unique
  (checked at startup and in tests). Login route is `/login?next=<relative path>`; validate `next`
  with `safeNextPath()`.
* MFA prompt: if any API call returns `mfa_required`, show the link to `/account/security`.

### 9.2 Routes per role

| Path | Access | Owner | Primary roles |
|---|---|---|---|
| `/` , `/catalogue`, `/announcements` | public | foundation / WP3 / WP4 | everyone |
| `/login`, `/login/mfa`, `/password/forgot`, `/password/reset` | public | WP1 | everyone |
| `/dashboard` | authenticated | foundation | all |
| `/account/profile`, `/account/security` | authenticated | WP1 | all |
| `/privacy` | authenticated | WP6 | all |
| `/messages` | authenticated | WP4 | S, I, H, R |
| `/my/courses` | enrolment.view_own, offering.view | WP3 | S, I, H, R |
| `/courses/:offeringId`, `…/modules`, `…/announcements`, `…/forum`, `…/attendance` | content/announcement/forum/attendance view perms | WP4 | S, I, H |
| `/courses/:offeringId/assignments`, `/assignments/:id`, `/assignments/:id/submissions` | assignment/submission perms | WP5 | S, I, H |
| `/courses/:offeringId/quizzes`, `/quizzes/:id/edit`, `/quizzes/:id/attempt`, `/quizzes/:id/attempts` | quiz perms | WP5 | S, I, H |
| `/courses/:offeringId/gradebook`, `/approvals/grades`, `/my/grades`, `/grade-requests` | grade perms | WP5 | I, H, S, R |
| `/my/transcript`, `/my/certificates`, `/records/transcripts`, `/reports`, `/reports/exports` | records perms | WP6 | S, R, H, I |
| `/academics/{faculties,departments,programmes,terms,courses,offerings}`, `/academics/offerings/:id/{enrolments,instructors}` | structure perms | WP3 | R, H |
| `/admin/{users,users/:id,grants,access-review,system}` | user/role/system perms | WP2 | X, R, H |
| `/admin/announcements` | announcement.manage_public | WP4 | R, X |
| `/privacy/requests` | dsr.view, dsr.process | WP6 | A, X, R |
| `/audit/logs`, `/audit/verify` | audit.view, audit.verify | WP6 | A, X |

---------------------------------------------------------------------------------------------------

## 10. Change control (FROZEN files)

Builders must not edit these. Need a change? Stop and report
`ESCALATE: foundation change needed — <file> — <reason>`.

* `backend/config/**`, `backend/conftest.py`, `backend/requirements*.txt`, `backend/pyproject.toml`
* `backend/apps/*/models.py`, `backend/apps/*/migrations/**`, `backend/apps/*/apps.py`
* `backend/apps/core/**` (exception: WP7 may add `apps/core/management/commands/rotate_field_keys.py`)
* `backend/apps/rbac/{models,catalogue,services,permissions}.py`, `backend/apps/rbac/management/**`
* `backend/apps/audit/{models,services}.py`, `backend/apps/audit/management/**`
* `backend/apps/accounts/{models,middleware,validators}.py`, `backend/apps/accounts/services/sessions.py`
* Foundation tests: `apps/core/tests/**`, `apps/rbac/tests/test_rbac.py`, `apps/rbac/tests/test_drf_permissions.py`, `apps/audit/tests/test_audit_chain.py`, `apps/assessment/tests/test_constraints.py`
* `frontend/package.json`, `package-lock.json`, `vite.config.ts`, `tsconfig.json`, `eslint.config.js`, `index.html`
* `frontend/src/{main.tsx,index.css,app/**,auth/**,lib/**,components/**,pages/**,test/**}`

New npm or pip dependencies are requested from the router, not added by builders.

Approved changes to FROZEN files (owner approval required; record each here):

* 2026-11-28 `backend/apps/rbac/services.py`: student rule D25 (`is_staff_permission`, `student_offering_ids`, `blocked_by_student_rule`; `matching_roles` and `scope_q` refuse staff permissions on offerings the user studies in). Changed with owner approval for this one rule; no other behaviour changed.
* 2026-12-05 WP1 (SRS conformance) `backend/config/settings/{base,test}.py`: session timeouts, Argon2 hasher, Referrer-Policy, limiter settings, query allowlist middleware; `test.py` sets `LOGIN_BACKOFF_BASE_SECONDS = 0`.
* 2026-12-05 WP1 `backend/apps/core/serializers.py` (new), `backend/apps/core/params.py` (new): strict serializer bases and `enum_param`.
* 2026-12-05 WP1 `backend/apps/core/middleware.py`: `QueryParamAllowlistMiddleware`.
* 2026-12-05 WP1 `backend/apps/core/net.py` (new, `network_prefix`) and `backend/apps/core/tests/test_strict_input.py` (new foundation test).
* 2026-12-05 WP1 `backend/apps/accounts/middleware.py`: docstring only (15 min / 8 h).
* 2026-12-05 WP1 `frontend/src/lib/api.ts`: `referrerPolicy: 'strict-origin'` on both fetch calls (D27).
* 2026-12-05 WP3 `backend/apps/accounts/models.py` (+ `migrations/0002_tokens.py`): `RefreshToken`, `RevokeReason`, session columns (`session_key_hash` rename, device binding, revoke reason).
* 2026-12-05 WP3 `backend/apps/accounts/services/sessions.py`, `backend/apps/accounts/middleware.py`: `revoke_sessions`, `issue_tokens`, cookie helpers, `session_state`, drift handling.
* 2026-12-05 WP3 `backend/apps/core/authentication.py`: `SessionBoundJWTAuthentication` (replaces `StrictSessionAuthentication`), `CsrfFailed`, `CsrfOnlySessionAuthentication`.
* 2026-12-05 WP3 `backend/apps/core/testing.py`: `login()` issues tokens and sets the bearer and refresh cookie.
* 2026-12-05 WP3 `backend/config/settings/{base,prod,dev,test}.py`: JWT and refresh-cookie settings, key validation in `prod.py`.
* 2026-12-05 WP3 `backend/requirements.txt`: PyJWT 2.15.1.
* 2026-12-05 WP3 `frontend/src/lib/api.ts`, `frontend/src/auth/AuthContext.tsx`: in-memory access token, refresh, upload/download helpers, silent refresh on load.
* 2026-12-05 WP3 review `backend/apps/privacy/services.py`: erasure clears session fingerprints, retention prunes expired refresh tokens, export lists `ua_family` and `last_refreshed_at`.
* 2026-12-05 WP3 `docker-compose.yml`, `deploy/**`: `jwt_signing_key` secret, Vault template, nginx refresh location, WAF exclusions, pgAudit table list.
* 2026-12-05 WP2 `backend/apps/assessment/models.py` (+ `migrations/0003_submission_files.py`): `SubmissionFile`, `ScanStatus`, RLS and the two SECURITY DEFINER functions; `Submission` docstring.
* 2026-12-05 WP2 `backend/config/settings/{base,prod}.py`: upload, ClamAV and scanner settings, `upload` throttle, `assessment-rescan-pending` beat entry, prod guards.
* 2026-12-05 WP2 `backend/apps/core/middleware.py`: `BodySizeLimitMiddleware` raises the cap on the upload route only. `backend/apps/core/tests/test_prod_settings.py`: upload guards.
* 2026-12-05 WP2 `backend/apps/privacy/services.py`: data export lists file metadata; erasure redacts `original_filename`.
* 2026-12-05 WP2 `backend/Dockerfile`, `docker-compose.yml`, `deploy/**`: uploads volume, `scan` network, `clamav` service and `clamd.conf`, nginx upload location, WAF body limits and rule 10005, egress allow-list, pgAudit table list.
* 2026-12-05 WP4 `backend/apps/accounts/models.py` (+ `migrations/0003_recovery_codes.py`): `MfaRecoveryCode`.
* 2026-12-05 WP4 `backend/apps/assessment/models.py` (+ `migrations/0004_grade_version.py`): `Grade.version`.
* 2026-12-05 WP4 `backend/apps/records/models.py` (+ `migrations/0001_issued_transcripts.py`): `IssuedTranscript`.
* 2026-12-05 WP4 `backend/config/settings/{base,prod,dev,test}.py`: `TRANSCRIPT_SIGNING_KEY`, `verify` throttle rate, prod key checks and `REQUIRE_TRANSCRIPT_SIGNING_KEY`.
* 2026-12-05 WP4 `backend/requirements.txt`: fpdf2 2.9.0, segno 1.6.6 (DejaVu fonts and licence in `apps/records/fonts/`).
* 2026-12-05 WP4 `docker-compose.yml`, `deploy/scripts/init-secrets.sh`, `deploy/vault/**`: `transcript_signing_key` secret (backend only; worker and migrate set `REQUIRE_TRANSCRIPT_SIGNING_KEY=false`), Vault template.
* 2026-12-05 WP4 `deploy/backup/{common,pg-dump-nightly,base-backup,restore}.sh`: `record_backup_event` calls.
* 2026-12-05 WP4 `backend/apps/privacy/services.py`: erasure deletes recovery codes and revokes issued transcripts. `frontend/src/features/**`: recovery codes, grade `If-Match`, transcript downloads and verifier, security dashboard.
* 2026-12-05 WP5 `backend/config/settings/{base,prod,dev,test}.py`, new `demo.py` and `schema.py`: `DEMO_TOOLS_ENABLED` (hard-coded False in prod), demo overrides read only from `DEMO_*` names, offline OpenAPI settings.
* 2026-12-05 WP5 `backend/apps/core/management/commands/seed_demo.py`, `backend/apps/core/demo.py`, new `demo_guard.py`, `seed_loadtest.py`, `mint_loadtest_sessions.py`; `backend/apps/accounts/services/device.py`: `device_hash_for(ua, ip)`.
* 2026-12-05 WP5 `backend/requirements-dev.txt`: drf-spectacular 0.30.0 (dev only).
* 2026-12-05 WP5 `docker-compose.yml`, `deploy/**`: `deploy/nginx/rate-limits.conf` split out, `deploy/loadtest/`, `deploy/compose/loadtest.yml` (k6 service), AES256 pin in `deploy/backup/common.sh` and its check in `restore.sh`, EXIT-trap cleanup in `restore.sh`.
* 2026-12-05 WP6 new top-level `security-tests/` (pytest DAST suite, ZAP plan, `run_dast.sh`) and `deploy/compose/dast.yml` (demo settings plus `DEMO_JWT_ACCESS_TTL_SECONDS`, D41). `docker-compose.yml` is unchanged.
* 2026-12-05 WP7b (SRS conformance, D43) `backend/apps/assessment/models.py` (+ new `migrations/0005_encrypt_grade_free_text.py`): grade free text encrypted; `backend/apps/core/management/commands/rotate_field_keys.py`: insert-only trigger handling; `backend/apps/rbac/catalogue.py` (B101 only); `backend/apps/accounts/models.py` and `backend/apps/accounts/services/sessions.py` (one `# nosec B105` comment each); `backend/apps/core/tests/test_postgres_controls.py` (line 118 only), new `backend/apps/core/tests/test_crypto_grade_text.py`.
* 2026-12-05 WP7c (SRS conformance, D44) `backend/apps/audit/management/commands/record_backup_event.py`: `warm_copy` kind; `backend/apps/audit/dashboard.py` and `frontend/src/features/audit/SecurityDashboardPage.tsx` (not frozen): the "Immutable copy" line; new `deploy/minio/**`, `deploy/backup/{mc-transfer,fetch-warm}.sh`, `deploy/compose/loadtest-minio.yml`; `docker-compose.yml` gains the `storage` profile services (minio, minio-init, mc-backup), the `storage` network and four secrets; new tests `backend/apps/core/tests/test_minio_tier_config.py`, additions to `test_dashboard.py`, `securityDashboard.test.tsx` and `test_gen_internal_certs.py`.

---------------------------------------------------------------------------------------------------

## 11. Work packages

All seven can run **in parallel**: the foundation already provides every model, the `/me`
contract (`describe_access`), the session helpers, test fixtures and the route registry. Each
package owns only the paths listed; anything else is read-only for it.

| WP | Name | Owns (create/edit) | Depends on (read-only use) |
|---|---|---|---|
| **WP1** | Identity, sessions and MFA | `backend/apps/accounts/{views.py, serializers.py, urls.py, tasks.py, throttles.py}`, `backend/apps/accounts/services/{auth.py, mfa.py, passwords.py, notifications.py}`, `backend/apps/accounts/tests/test_api_*.py`; `frontend/src/features/auth/**` | sessions service, validators, rbac `describe_access`, audit |
| **WP2** | Administration and RBAC management | `backend/apps/rbac/{views.py, serializers.py, urls.py}`, `backend/apps/rbac/tests/test_api_*.py`, `backend/apps/administration/**` (except `models.py`, `apps.py`, `migrations/`); `frontend/src/features/admin/**` | rbac services (`grant_role`, `revoke_grant`), accounts models + `revoke_user_sessions`, password-reset token model |
| **WP3** | Academic structure and enrolment | `backend/apps/academics/{views.py, serializers.py, urls.py, services.py}`, `backend/apps/academics/tests/test_api_*.py`; `frontend/src/features/academics/**` | rbac services |
| **WP4** | Course delivery | `backend/apps/delivery/{views.py, serializers.py, urls.py, services.py, validators.py}`, `backend/apps/delivery/tests/test_api_*.py`; `frontend/src/features/delivery/**` | academics models |
| **WP5** | Assessment and grading | `backend/apps/assessment/{views.py, serializers.py, urls.py, tasks.py}`, `backend/apps/assessment/services/**`, `backend/apps/assessment/tests/test_api_*.py`; `frontend/src/features/assessment/**` | academics models, `rls_user` |
| **WP6** | Records, privacy and audit viewer | `backend/apps/records/**` (except `models.py`, `apps.py`, `migrations/`), `backend/apps/privacy/{views.py, serializers.py, urls.py, services.py}`, `backend/apps/privacy/tests/test_api_*.py`, `backend/apps/audit/{views.py, serializers.py, urls.py}`, `backend/apps/audit/tests/test_api_*.py`; `frontend/src/features/{records,privacy,audit}/**` | assessment/academics/accounts models, audit services |
| **WP7** | DevSecOps and infrastructure | `.github/**`, `deploy/**`, `docker-compose.yml`, `backend/Dockerfile`, `backend/gunicorn.conf.py`, `backend/.dockerignore`, `docs/ops/**`, `backend/apps/core/management/commands/rotate_field_keys.py` | everything (read) |

Acceptance criteria common to WP1–WP6: every endpoint in section 8 for the package exists with
the stated permission and rules; tests per 6.3 pass on SQLite (`pytest`) **and** PostgreSQL
(`docker compose --profile test run --rm test`); `npm run lint`, `npm test`, `npm run build`
pass; placeholders for the package's routes replaced by real pages; no frozen file touched.

WP-specific acceptance:

* **WP1**: login timing parity for unknown emails; lockout after 5 failures/15 min; CAPTCHA flag
  after 3; MFA required before `start_session` for staff and users with factors; TOTP replay
  rejected; reset token single-use, 15-minute expiry, never logged; sessions list/revoke; tests
  for each.
* **WP2**: no self-grant (API 403); REGISTRAR cannot grant HOD/AUDITOR/SYSADMIN; HOD grants only
  INSTRUCTOR in own department; SYSADMIN via API → 409; sensitive profile reads audited;
  `grant_sysadmin` command with tests.
* **WP3**: FACULTY-scoped registrar cannot touch another faculty; instructor assignment creates
  grant + enrolment atomically with term-end expiry; public catalogue exposes no personal data.
* **WP4**: unpublished modules invisible to students; VIDEO host allow-list; message recipient
  rule; forum XSS payloads stored sanitised; attendance only for enrolled students.
* **WP5**: deadline/lateness and quiz timer from server clock; answer keys never in any response
  (assert over every serializer); grader cannot approve own grade (API 403 + DB); published grade
  immutable except via decided request with history + audit; students see only PUBLISHED grades.
* **WP6**: transcripts include COMPLETED enrolments (alumni); HOD transcript view limited to own
  departments; every transcript/export access audited; CSV injection neutralised; erasure
  anonymises without breaking FKs; audit API has no write routes.
* **WP7**: GitHub Actions workflow running Bandit, Semgrep (incl. a rule banning `raw(`, `extra(`,
  `cursor.execute` outside `apps/core` and migrations, and `dangerouslySetInnerHTML`), pip-audit,
  `npm audit --audit-level=high`, Gitleaks, Trivy (images), OWASP ZAP baseline against the compose
  stack, backend tests on Postgres, frontend lint/test/build; Dependabot config; nginx image with
  ModSecurity + OWASP CRS 4 (`owasp/modsecurity-crs:nginx-alpine`) behind a flag; Postgres TLS
  (`DB_SSLMODE=verify-full`) with generated certs; pgAudit-enabled Postgres image option;
  cloudflared service (profile `edge`); Vault Agent example config rendering `/run/secrets/*`;
  Loki/Promtail and Wazuh agent stub configs; nightly encrypted `pg_dump` script (35-day
  retention) and restore runbook; egress allow-list doc; `rotate_field_keys` command
  (re-encrypt all encrypted columns with the active key, batch, idempotent, audited). Actions
  pinned to commit SHAs (tag in a trailing comment) and container images to versions.

Suggested order inside a package: serializers → services → views/urls → backend tests → pages.

---------------------------------------------------------------------------------------------------

## 12. Running and testing

Backend (local, SQLite, Windows/Git Bash):

```
cd backend
py -m venv .venv && .venv/Scripts/python -m pip install -r requirements-dev.txt
.venv/Scripts/python -m pytest -q                       # SQLite: Postgres-only tests are skipped
export FIELD_ENCRYPTION_KEYS=<from: python manage.py generate_keys>   # dev server only
.venv/Scripts/python manage.py migrate && .venv/Scripts/python manage.py runserver
DEMO_PASSWORD='<12+ chars>' .venv/Scripts/python manage.py seed_demo   # synthetic users (dev settings only; D39)
DEMO_PASSWORD='<12+ chars>' DEMO_TOTP_SEED='<random>' .venv/Scripts/python manage.py seed_demo --totp   # + staff TOTP pre-enrolled
```

Full stack (Docker):

```
sh deploy/scripts/init-secrets.sh                 # once; creates ./secrets (git-ignored)
docker compose up -d --build                      # https://localhost:8443 (self-signed)
docker compose run --rm -e DJANGO_SETTINGS_MODULE=config.settings.demo -e DEMO_PASSWORD -e DEMO_TOTP_SEED migrate   python manage.py seed_demo --allow-non-debug --totp   # demo data; refuses unless FRONTEND_ORIGIN is localhost (D39)
docker compose --profile test run --rm test       # backend tests on PostgreSQL 16 (incl. RLS)
docker compose exec backend python manage.py check --deploy
BOOTSTRAP_PASSWORD='<12+ chars>' docker compose run --rm migrate python manage.py bootstrap_sysadmin --email admin@example.org
```

Frontend:

```
cd frontend && npm install && npm run lint && npm test && npm run build
npm run dev                                        # http://localhost:5173, proxies /api to :8000
```

OpenAPI (D40, offline only): `cd backend && DJANGO_SETTINGS_MODULE=config.settings.schema .venv/Scripts/python manage.py spectacular --file ../docs/api/openapi.yaml --validate`;
Postman and load test: `docs/api/README.md`, `loadtest/README.md`. DAST (pytest suite and authenticated ZAP scan, load-test project only): `security-tests/README.md`, `sh security-tests/run_dast.sh`. Top-level quick start: `README.md`.

Other commands: `manage.py sync_rbac`, `manage.py verify_audit_chain [--anchor <json|file>]`,
`manage.py anchor_audit_chain` (also run hourly by Celery beat), `manage.py generate_keys`,
`manage.py apply_retention [--apply] [--max N]` (dry-run counts by default; also run daily by Celery beat),
`manage.py recover_account --user <email> [--reactivate] [--reset-mfa]` (break-glass console recovery: audited as SYSTEM, raises `breakglass.*` alerts). Operational procedures (secrets, TLS,
backups, Turnstile keys): `docs/ops/`.

---------------------------------------------------------------------------------------------------

## 13. Known gaps and risks (tracked)

* Recovery codes (WP4, D37): generating a new set asks for the account password only (step-up through `_reauth_failure`), not a fresh second factor. This is the spec's choice. Residual risk: a session that holds the password and is already MFA-verified (or an attacker with both an open session and the password) can replace the codes; mitigated by the notice e-mail `recovery_codes_generated`, the audit row, and that old codes stop working at once.
* Coursework files (WP2): the web tier and the Celery worker share one database role (`lms_app`), so the owner's database session (for example an SQL injection in a student request) can set its own PENDING file to CLEAN; the `submission_files_guard` trigger limits what an UPDATE can change but cannot tell the two callers apart. **Mitigated by two-factor CLEAN:** a file is served only when its row is CLEAN *and* the scan worker has moved it from `files/` into `clean/`; a status changed by SQL alone answers 409, is audited DENIED and raises `upload.clean_without_file`. **Residual risk (accepted for this milestone):** code execution inside the backend or worker container (same uid, same `uploads` volume) could move a file into `clean/` itself. Full fix: a separate worker DB role with UPDATE on the scan columns only, and a web-tier mount without write access to `clean/`. The PDF check inflates only Flate object streams; streams under ASCII85, LZW or chained filters, and encrypted PDFs (refused), are left to clamd.

1. MFA flows, lockout, Turnstile, email notifications: specified, built in WP1.
2. Vault, Cloudflare Tunnel, ModSecurity, pgAudit, Wazuh, Loki, backups: stubs/docs (WP7).
3. Postgres TLS is `prefer` in the local stack; production must use `verify-full` (WP7).
4. Local secrets are world-readable files inside a private directory (Compose file-secret
   limitation); production uses Vault Agent with per-service ownership.
5. RLS GUC is defence in depth only (D15). The RLS helper function mirrors `rbac.services`; if
   scope rules change, both must change together (architect).
6. Retention job built: `privacy.retention_anonymise` (daily, Celery beat) / `manage.py apply_retention [--apply] [--max N]`
   anonymises ACTIVE graduates (only STUDENT enrolments, none ACTIVE, >=1 COMPLETED, last term ended more than
   `RETENTION_YEARS` ago, default and minimum 6) via `anonymise_user`, audited. Kept: anyone with a non-STUDENT grant
   in the window, deans, heads, coordinators of offerings in the window, open DSRs. SUSPENDED/LOCKED accounts are
   held (stand-in for legal hold; reported as `held` by the dry run). The run anonymises nobody and audits
   `privacy.retention.aborted` (ERROR) if more than `RETENTION_MAX_PER_RUN` (default 100) qualify or no term
   ended within the last year (clock/data sanity).
7. ESLint 9 is in maintenance; plan the ESLint 10 upgrade with Dependabot (WP7).
8. Messages have no UPDATE (or DELETE) RLS policy by design: no feature edits a message, so
   `lms_app` cannot modify one. Add a policy only together with a reviewed edit feature.
9. Rubrics (D19) are a minimal JSONB design; per-criterion feedback text and rubric templates
   shared across assignments are not built.
10. The Mailpit catcher is temporary (R19): `deploy/compose/mailcatcher.yml`, plain SMTP container-to-container on
    the host, UI on 127.0.0.1 with login. It catches all mail, including reset links. Remove it once a TLS relay
    exists (`docs/ops/deploy.md`).
11. The TOTP enrolment path has not been browser-tested; only passkey enrolment and sign-in were (1 December 2026
    retest, `hod_cs` and `sysadmin`).
* Dynamic testing (WP6): the DAST suite and the authenticated ZAP active scan ran against the isolated load-test project with `DEMO_JWT_ACCESS_TTL_SECONDS=3600` (D41), not against production settings or the live site; refresh, logout and session-management endpoints are excluded from the scan (rotation would end it), so those are covered only by the pytest checks. Uploads were exercised without ClamAV (files stay PENDING). Evidence: `docs/evidence/dast/2026-12-05/`, `docs/evidence/loadtest/2026-12-05/`.
