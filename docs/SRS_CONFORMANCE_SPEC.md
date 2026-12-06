# SecureLearn LMS: SRS Conformance Specification (Milestone 3)

Source of requirements: `docs/KH6000CMD_Enterprise_SRS_and_Rubric_v3.docx` (SRS-KH6000CMD-ENT-v3.0).
This file closes the gaps between the built system (`docs/SPEC.md`) and that SRS. It is written for
implementers: each work package (WP) below can be implemented and verified on its own, in the order given
in section 2. Where this file is silent, `docs/SPEC.md` (sections 6.1 to 6.3: R-PERM, R-SCOPE, R-OWNER,
R-AUDIT, R-SQL, R-ERRORS ...) applies unchanged. If both are silent, stop and raise the question.

Branch: `milestone3-srs-conformance`. Deadline: 13 December 2026. Keep every change minimal.

---------------------------------------------------------------------------------------------------

## 0. Rules for every WP

1. **Frozen files.** `docs/SPEC.md` section 10 freezes several files. Each WP below lists the frozen
   files it may change ("Frozen-file approvals"). That list is the design approval. The implementer
   appends one line per approved file to SPEC.md section 10 ("Approved changes ...") in the same change.
   Anything not listed stays frozen.
2. **New dependencies** are approved only where a WP names them. Pin the exact latest stable version
   at implementation time in `backend/requirements*.txt`, then run `pip-audit -r backend/requirements.txt --strict`
   (it must exit 0).
3. **Schema changes** are approved only where a WP names them. Each WP that changes schema ships its own
   migration(s). Postgres-only SQL (RLS, functions) goes in `migrations.RunSQL` behind a vendor check,
   following the pattern in `apps/core/migrations/0001_postgres_security.py` (no-op on SQLite).
4. **Error envelope and codes.** Use `apps.core.exceptions.error_body` / DRF exceptions. New codes
   introduced here are listed per WP. Add each one to SPEC.md section 6.2.
5. **Never** log or audit raw tokens, refresh cookies, recovery codes, TOTP secrets, file contents or
   original file names. Audit `object_id` holds ids only.
6. **Test commands** (Git Bash, from the repo root `C:/Users/seift/Documents/Security CW/securelearn`):
   * Backend on SQLite: `cd backend && .venv/Scripts/python -m pip install -r requirements-dev.txt && .venv/Scripts/python -m pytest -q`
   * Backend on PostgreSQL 16 (RLS, triggers): `docker compose --profile test build test && docker compose --profile test run --rm test`
   * Frontend: `cd frontend && npm run lint && npm test && npm run build`
   * Every WP must leave all three green. Previously passing tests may only change where this spec
     changes the behaviour they assert. Say which ones in the hand-back.

---------------------------------------------------------------------------------------------------

## 1. Decisions (continue SPEC.md section 1; copy D27 to D41 there when the WP lands)

| # | Decision | Why |
|---|---|---|
| D27 | **Referrer-Policy: no-referrer** on every response (Django `SECURE_REFERRER_POLICY` and nginx). The SPA's API client sets `referrerPolicy: 'strict-origin'` **per fetch** for its own same-origin `/api/v1` calls. | M05-04. On HTTPS, Django's CSRF check needs `Origin` or `Referer`. Per the Fetch spec, `Origin` can be serialised as `null` when the document policy is `no-referrer`, and Django then rejects (`null` is not a trusted origin). Accepting `Origin: null` would also accept sandboxed or `data:` origins, so that is refused. The per-request override only affects first-party requests, sends at most our own origin, and leaks nothing cross-site. `VideoEmbed` already overrides per element for YouTube/Vimeo (they refuse embeds without a referrer). |
| D28 | **Argon2id m=64 MiB (65536 KiB), t=3, p=4** via `apps.accounts.hashers.SecureLearnArgon2PasswordHasher` (subclass, same `algorithm = "argon2"`). It replaces Django's Argon2 hasher as the first entry. Existing hashes (Django default m=100 MiB, t=2, p=8) are upgraded on the next successful password check through Django's `must_update`. | M01-05 asks for at least 64 MiB and 3 iterations. 64 MiB x 3 costs about the same as the old 100 MiB x 2, so login latency does not change. |
| D29 | **15 min sliding idle, 8 h absolute** (`SESSION_COOKIE_AGE = 900`, `SESSION_ABSOLUTE_TIMEOUT_SECONDS = 28800`). | M06-06. |
| D30 | **Attempt limiter with exponential backoff** (`apps/accounts/services/attempts.py`) on login, refresh and password reset. It keys on the client IP and on the SHA-256 of the normalised e-mail (unknown e-mails are keyed the same way, so nothing can be enumerated). It returns 429 `rate_limited` with `Retry-After`. It never sleeps server-side. **Amendment (WP1 review, 2026-12-05):** the SRS wording "5 failures per IP and per account" is enforced as **5 per IP+account pair and 5 per account (both with backoff)**, plus an **IP-only counter that is threshold-only (no backoff) at 50 per window** (`LOGIN_IP_FAILURE_THRESHOLD`, `RESET_IP_REQUESTS_PER_WINDOW`, configurable). Deviation from the SRS literal "5 per IP": a hard 5-per-IP limit lets one attacker behind a campus NAT lock every student out of sign-in. IPs are normalised before keying (IPv4 as-is, IPv6 to its /64, `apps/core/net.py`). The limiter is atomic: `attempts.reserve` counts the attempt with `cache.incr` before credentials are checked and decides from the returned count; success resets the account and pair keys and only releases (never clears) the IP-only key; a valid password-reset confirm also resets the owner's account and pair keys; a CAPTCHA refusal, a malformed MFA body, a weak new password on reset confirm and the password stage of an MFA login are not counted. When the client IP is unknown the IP keys are skipped and an error is logged. **Refresh keys (WP3):** `POST refresh/` keys failures on the session family (5, backoff), the IP+family pair (5, backoff) and the IP alone (`REFRESH_IP_FAILURE_THRESHOLD`, 50, threshold-only), with the same `network_prefix` IP normalisation. Settings: `REFRESH_FAILURE_THRESHOLD = 5`, `REFRESH_IP_FAILURE_THRESHOLD = 50`. Only an invalid, reused, mis-bound or inactive refresh cookie counts; a missing cookie or session (`no_session`), a benign retry and a drift answer do not. | M08-02: at most 5 failures per 15 min per IP and per account, with backoff. Server-side sleeping would tie up gunicorn workers (DoS).  |
| D31 | **Strict input everywhere.** (a) Every serializer rejects keys that are not writable fields (`apps.core.serializers.StrictFieldsMixin`). (b) A middleware rejects query parameters a view does not declare, and repeated parameters. (c) Every path variable uses a typed converter (`uuid` or an enum regex). | M05-02, constraint 3. |
| D32 | **Session-bound EdDSA access JWT plus a rotating refresh cookie.** This supersedes D3's "refresh rotation = session-key rotation". An authenticated API request needs **both** the existing server-side session cookie **and** `Authorization: Bearer <JWT>`, and they must name the same user and registry row (`sid`). The refresh token lives only in the `__Host-refresh_token` cookie, rotates on every `POST /auth/refresh/`, and a replayed one revokes the whole family (the `sessions` row). Revocation adds every live `jti` to a Redis deny-list. The JWT carries **no roles or permissions**: authorisation stays server-side per request. **Reuse grace window (WP3 review):** `REFRESH_REUSE_GRACE_SECONDS = 30`. A rotated token presented again is a benign lost-response retry, not reuse, only if ALL hold: it was rotated within the grace window; its direct successor (generation + 1) exists and is unused (checked under `select_for_update`); the request's Django session is the family's own (`sid`); the family is active; and the device binding is intact. The server then marks the successor used, deny-lists its access `jti`, issues generation `max + 1` and answers 200, and the family stays live. Anything else (older than the window, successor already used so the token is two generations old, another session, revoked family) revokes the family as `REFRESH_REUSE`. Deny-list writes happen in `transaction.on_commit` with one `cache.set_many`; a cache failure is logged, never raised (the registry check still refuses the tokens). Anonymous token rejections are audited at most once per network prefix and code per minute (every one is still in the security log). `POST logout/` accepts the session cookie plus CSRF without a bearer, so a user with an expired token can still sign out. | M06-03/04/06 with the least code churn. The Django session keeps holding pre-auth and MFA state (D26) and drives the RLS GUC, so none of that code moves. A stolen access token is useless without the HttpOnly session cookie, and the cookies are useless without the in-memory token (they are not sent cross-site, and the token cannot be read by another origin). CSRF protection stays exactly as it is. |
| D33 | **Device binding = invalidation on drift.** `device_hash = HMAC-SHA256(SECRET_KEY-derived, ua_family + "\|" + network_prefix)`, where the prefix is IPv4 /24 or IPv6 /56. It is checked on every authenticated request and on refresh. On mismatch the session is revoked and the API answers 401 `session_drift`. No step-up flow. Prefixes are only compared within one address family: a switch between IPv4 and IPv6 with the same browser family is not drift (the binding is re-based on the new family, so drift inside it is detected from then on); a browser-family change is drift in any case. | M06-05 allows step-up **or** invalidation. Invalidation is smaller and fails safe. Known cost: users who change networks mid-session (mobile, VPN, iCloud Private Relay) must sign in again. |
| D34 | **Coursework files.** Stored as a UUIDv4 name with no extension in a Docker volume outside any web root. Validated by extension allowlist, declared MIME, magic bytes and structure checks. Scanned asynchronously by clamd (INSTREAM). **Fail closed:** a file can be downloaded (by anyone, the owner included) only when `CLEAN`. If clamd is unavailable the file stays `PENDING`. A detection moves the file to quarantine. Postgres RLS on `submission_files` mirrors `submissions`. | M02-01..04. |
| D35 | **Grade versioning.** `grades.version` increments on every write. `PATCH grades/{id}/` **requires** `If-Match: "<version>"`: missing gives 428, stale gives 412. | M03-04. An explicit integer is easier to test and to explain than a timestamp hash. |
| D36 | **Signed transcripts.** A dedicated Ed25519 key (`TRANSCRIPT_SIGNING_KEY`, never the JWT key) signs a canonical JSON payload. The issued payload, its hash and its signature are stored in `issued_transcripts`. A public `POST records/transcripts/verify/` takes `{transcript_id, sha256}` (the PDF's QR code carries both in a URL fragment). | M04-02. Key separation. The UUIDv4 id is unguessable, so verification discloses nothing to anyone who does not already hold the PDF. |
| D37 | **Recovery codes.** 10 codes of 80 random bits (16 Crockford base32 chars shown as `XXXX-XXXX-XXXX-XXXX`), hashed with a lighter Argon2id profile (m=19 MiB, t=2, p=1), single use, shown once. Using one counts as a second factor (marks the session MFA-verified, D26). | M01-06. NIST SP 800-63B: look-up secrets under 112 bits must be stored with a password hash. The lighter profile keeps generating 10 codes under about 0.3 s. |
| D38 | **CISO dashboard** uses the existing `audit.view` permission (AUDITOR, SYSADMIN), so the catalogue does not change. Backup status comes from audit rows written by a `SERVICE:backup` actor through `manage.py record_backup_event`, called by the host backup scripts. | M10-02, SERVICE_ACCOUNT actor. Tamper-evident, and adds no new storage. |
| D39 | **Demo tooling gate.** `DEMO_TOOLS_ENABLED` is True only in `dev.py`, `test.py` and the new `demo.py`, and is hard-coded False in `prod.py`. `demo.py` = prod settings + the flag, and refuses to load unless `FRONTEND_ORIGIN`'s host is `localhost` or `127.0.0.1`. Demo commands check the flag **and** the host again. | Constraint 4 (deterministic seed) without a password-less backdoor on a real deployment. The local Docker stack runs prod settings, so a separate module is needed. |
| D40 | **OpenAPI is generated offline** (drf-spectacular in requirements-dev only, `config/settings/schema.py`). No schema URL is served in any environment. | Constraint 4 without publishing an attack map. |
| D41 | **DAST-only setting:** under `demo.py` only, `DEMO_JWT_ACCESS_TTL_SECONDS` (up to 3600) replaces the access-token TTL so one ZAP active scan stays authenticated. `prod.py` never reads it and caps `JWT_ACCESS_TTL_SECONDS` at 900. | ZAP cannot run the refresh rotation itself. Recorded as a test-environment deviation in the evidence. |

Out of scope (state this in the report RTM): M06-07 DPoP (P3), M07-05 crypto-shredding (P3), OIDC SSO.

---------------------------------------------------------------------------------------------------

## 2. Order and dependencies

| Order | WP | Depends on | Why this order |
|---|---|---|---|
| 1 | WP1 Quick conformance fixes | none | Adds `StrictFieldsMixin`, the attempt limiter and the query allowlist, which later WPs reuse. |
| 2 | WP3 Tokens | WP1 (limiter, strict serializers) | Changes the DRF auth class, `apps/core/testing.login()` (every test uses it) and `frontend/src/lib/api.ts`. Later WPs build on these. |
| 3 | WP2 Coursework upload | WP1, WP3 (`api.upload`/`api.download` must carry the bearer) | |
| 4 | WP4 Extras | WP3 (token issuance on recovery login, `last_refreshed_at`), WP2 (upload counts on the dashboard) | |
| 5 | WP5 Ops and test tooling | WP1 to WP4 (OpenAPI must cover every endpoint) | The GPG and README parts can run in parallel with WP2/WP4 (disjoint files). |
| 6 | WP6 DAST | all | Uses uploads (IDOR), refresh (replay), the demo seed with TOTP and the OpenAPI file (ZAP). |

Run one WP at a time, so no two WPs edit the same file at once (api.ts, settings, compose).

---------------------------------------------------------------------------------------------------

## WP1: Quick conformance fixes

**SRS:** M06-06 (timeouts), M01-05 (Argon2id), M05-04 (Referrer-Policy), M05-02 (strict schemas),
M08-02 (backoff).

**Frozen-file approvals:** `backend/config/settings/{base,prod,dev,test}.py`, `backend/apps/core/serializers.py` (new),
`backend/apps/core/params.py` (new), `backend/apps/core/middleware.py`, `backend/apps/accounts/middleware.py` (docstring only),
`frontend/src/lib/api.ts` (referrerPolicy only).

### Files

* New: `backend/apps/accounts/hashers.py`, `backend/apps/accounts/services/attempts.py`,
  `backend/apps/core/serializers.py`, `backend/apps/core/params.py`.
* Edit: `backend/config/settings/base.py`, `backend/apps/core/middleware.py`, `backend/apps/accounts/views.py`,
  every `backend/apps/*/serializers.py`, the `views.py` files that read `query_params`
  (academics, administration, assessment, audit, delivery, privacy, rbac, records), `backend/apps/rbac/urls.py`,
  `backend/apps/privacy/urls.py`, `deploy/nginx/security-headers.conf`, `frontend/src/lib/api.ts`,
  `backend/apps/accounts/middleware.py` (docstring: 15 min / 8 h).
* Tests: `backend/apps/accounts/tests/test_api_hardening_wp1.py` (new), `backend/apps/core/tests/test_strict_input.py` (new).

### Behaviour

**1. Timeouts.** In `base.py`: `SESSION_COOKIE_AGE = 15 * 60`, `SESSION_ABSOLUTE_TIMEOUT_SECONDS = 8 * 60 * 60`.
Update the comments. Nothing else changes: the sliding window is still `SESSION_SAVE_EVERY_REQUEST`, and
`start_session` already stamps `expires_at = now + SESSION_ABSOLUTE_TIMEOUT_SECONDS`.

**2. Argon2id.** `apps/accounts/hashers.py`:
```python
class SecureLearnArgon2PasswordHasher(Argon2PasswordHasher):
    """Argon2id, SRS M01-05: >= 64 MiB, >= 3 passes. algorithm stays "argon2" so existing hashes verify
    and are re-encoded on the next successful check (Django must_update)."""
    time_cost = 3
    memory_cost = 65536   # KiB = 64 MiB
    parallelism = 4
```
`base.py`: `PASSWORD_HASHERS = ["apps.accounts.hashers.SecureLearnArgon2PasswordHasher", "django.contrib.auth.hashers.PBKDF2PasswordHasher"]`.
Do **not** also list Django's `Argon2PasswordHasher` (same algorithm name). `test.py` keeps
`FastArgon2PasswordHasher`. No view changes: `check_credentials` and `_reauth_failure` already call
`user.check_password`, which runs the rehash setter.

**3. Referrer-Policy (D27).**
* `base.py`: `SECURE_REFERRER_POLICY = "no-referrer"`.
* `deploy/nginx/security-headers.conf`: `add_header Referrer-Policy "no-referrer" always;`
* `frontend/src/lib/api.ts`: add `referrerPolicy: 'strict-origin'` to **both** `fetch` calls (CSRF bootstrap
  and `apiRequest`), with a one-line comment citing D27. Change nothing else in that file in WP1.
* Do not touch `VideoEmbed.tsx`: it already sets `referrerPolicy="strict-origin-when-cross-origin"`.
* Manual check (record in the hand-back): in Chrome and Firefox against `https://localhost:8443`, log in
  (a POST), then fail 3 logins and confirm the Turnstile widget still renders and passes. If Turnstile
  breaks, set `script.referrerPolicy = 'strict-origin'` on the script element in `features/auth/turnstile.ts`.

**4. Strict input (D31).**

*(a) Serializers.* `apps/core/serializers.py`:
```python
class StrictFieldsMixin:
    """Reject any input key that is not a writable field of this serializer (M05-02)."""
    def to_internal_value(self, data):
        if not isinstance(data, Mapping):
            raise serializers.ValidationError({"non_field_errors": ["Expected a JSON object."]})
        writable = {name for name, f in self.fields.items()
                    if not f.read_only and not isinstance(f, serializers.HiddenField)}
        unknown = set(data.keys()) - writable
        if unknown:
            raise serializers.ValidationError({k: ["Unknown field."] for k in sorted(unknown)})
        return super().to_internal_value(data)

class StrictSerializer(StrictFieldsMixin, serializers.Serializer): ...
class StrictModelSerializer(StrictFieldsMixin, serializers.ModelSerializer): ...
```
* Make **every** serializer class in `backend/apps/*/serializers.py` inherit from `StrictSerializer` or
  `StrictModelSerializer`, including nested ones (`RubricCriterionSerializer`) and output-only ones (harmless).
  The `_Strict` class in `accounts/serializers.py` becomes `_Strict = StrictSerializer` or is replaced.
* Note the change: the old `_Strict` silently accepted read-only keys; the new one rejects them. If a
  frontend form sends read-only keys (for example `id` or `created_at` on PATCH), fix the **frontend
  payload**, not the mixin. Check every `api.post/put/patch` call in `frontend/src/features/**`.
* Raw-dict inputs already validated in services (`quiz.apply_marks`, `quiz.clean_answers`, WebAuthn
  `credential`) stay as they are. Confirm each rejects unknown keys and add a test if one does not.

*(b) Query parameters.* New `apps.core.middleware.QueryParamAllowlistMiddleware`, inserted in `MIDDLEWARE`
directly after `apps.accounts.middleware.SessionPolicyMiddleware`. It implements `process_view`:
* Applies only when `request.path.startswith("/api/")`.
* `cls = getattr(view_func, "cls", None) or getattr(view_func, "view_class", None)`.
* `allowed = set(getattr(cls, "allowed_query_params", ()))`. Add `{"page", "page_size"}` when `cls` is a
  subclass of `rest_framework.mixins.ListModelMixin`, or when `getattr(cls, "paginated", False)` is true.
* Any key of `request.GET` not in `allowed`, or present more than once (`len(getlist(k)) > 1`), gives
  `JsonResponse(error_body("validation_error", "Invalid input.", request_id, {k: ["Unknown query parameter."]}), status=400)`
  (or `"Repeated query parameter."`). This runs before authentication. That is intended and leaks nothing.
* Declare `allowed_query_params` on every view that reads `query_params`. Known readers: academics `views.py`
  (the two helpers near lines 40 and 50), administration `q`/`status`, assessment `status` (gradebook, queue,
  grade requests), audit (the `AuditFilterSerializer` field names), delivery `box`/`session_date`, privacy
  `status`/`type`, rbac `user`/`role`/`active`/`include_expired`. Re-grep `query_params` to find any others.
  Views that paginate by hand (`ProgressReportView`) set `paginated = True`.
* Values: `apps/core/params.py` gets `enum_param(request, name, choices) -> str | None`, which raises
  `ValidationError({name: ["Invalid value."]})`. Replace every "ignore if invalid" filter (for example
  `if wanted in GradeStatus.values`) with it, so an invalid value is a 400, not silently ignored.

*(c) Path variables.* `rbac/urls.py`: the three `<str:pk>` become `<uuid:pk>`. `privacy/urls.py`:
`re_path(r"^consents/(?P<purpose>" + "|".join(ConsentPurpose.values) + r")/withdraw/$", ...)`
(import the enum, do not hard-code the list).

**5. Exponential backoff and lockout (D30).** `apps/accounts/services/attempts.py`:
```python
@dataclass(frozen=True)
class AttemptKey:
    scope: str      # "login" | "refresh" | "reset" | "reset_confirm"
    kind: str       # "ip" | "account"
    value: str      # client IP, or the normalised e-mail; hashed with SHA-256 before use in a cache key
    threshold: int  # failures allowed in the window

def retry_after(keys: Iterable[AttemptKey]) -> int | None   # seconds the caller must wait, or None
def register_failure(keys: Iterable[AttemptKey]) -> None
def reset(keys: Iterable[AttemptKey]) -> None
```
* Window `W = settings.LOGIN_LOCKOUT_WINDOW_SECONDS` (900). The cache keys per AttemptKey are
  `att:{scope}:{kind}:{sha256(value)}:{n|first|last}`. `n` uses `cache.add(n, 0, W)` then `cache.incr`
  (atomic in Redis, keeps the TTL). `first` uses `cache.add(first, now, W)`. `last` uses `cache.set(last, now, W)`.
* `retry_after` for one key with `n` failures:
  * if `n >= threshold`: `ceil(first + W - now)` (the key is blocked until its window ends);
  * else if `n >= 2`: `max(0, ceil(last + min(LOGIN_BACKOFF_BASE_SECONDS * 2 ** (n - 1), LOGIN_BACKOFF_MAX_SECONDS) - now))`.
    With base 1 s that gives 2 s, 4 s, 8 s after the 2nd, 3rd and 4th failure;
  * else 0. The function returns the maximum over all keys, or None when that maximum is 0.
* New settings in `base.py`: `LOGIN_BACKOFF_BASE_SECONDS = 1`, `LOGIN_BACKOFF_MAX_SECONDS = 900`,
  `LOGIN_IP_FAILURE_THRESHOLD = 5`, `RESET_REQUESTS_PER_WINDOW = 5`.
* A blocked request gets `Response(error_body("rate_limited", "Too many attempts. Try again later.", rid), status=429)`
  with header `Retry-After: <seconds>`, plus `record("auth.backoff", request=request, outcome=Outcome.DENIED)`.
  The view **returns** this response; it never raises (ATOMIC_REQUESTS rule).
* Wiring (WP1 does login and reset; WP3 does refresh):
  * `LoginView.post`, right after the serializer and **before** the CAPTCHA check and any DB lookup:
    keys = account (normalised e-mail, threshold `LOGIN_LOCKOUT_THRESHOLD`) + ip (`client_ip`,
    threshold `LOGIN_IP_FAILURE_THRESHOLD`). If `retry_after` is set, answer 429. In `_invalid_login`,
    call `register_failure(keys)`. On success, `reset([account key])` only. The IP key is **never** reset
    on success, otherwise an attacker holding one valid account could clear their IP counter.
  * `_MfaLoginView.failed`: `register_failure` for the account key (`user.email`) and the ip key.
    Check `retry_after` at the start of each MFA step.
  * `PasswordResetRequestView`: each request counts against the account and ip keys
    (threshold `RESET_REQUESTS_PER_WINDOW`), whether or not the e-mail exists. Over the limit: 429.
  * `PasswordResetConfirmView`: an invalid or expired token counts against the ip key (threshold 5).
* **Amendment (review):** see the D30 amendment above. Keys are account, IP+account pair (threshold 5, backoff) and IP-only (threshold 50, no backoff); reset requests use the same shape with `RESET_REQUESTS_PER_WINDOW` and `RESET_IP_REQUESTS_PER_WINDOW`; reset confirm counts only invalid/expired tokens per IP; `attempts.reserve` is the atomic entry point.
* Keep the existing DB lockout (`register_failure` in `services/auth.py`, `locked_until`) and the CAPTCHA
  counter unchanged. The limiter is an extra layer.

### Security requirements

* Responses for unknown and known e-mails must stay indistinguishable: same status, body and headers,
  limiter included (the limiter keys on the e-mail hash, never on `user.pk`).
* No `time.sleep` anywhere on the request path.
* Unknown-field errors name only the offending key, never echo its value.

### Tests (add; all must pass on SQLite and Postgres)

* `test_hasher_params`: `SecureLearnArgon2PasswordHasher().params()` has time_cost 3, memory_cost 65536, parallelism 4;
  and `config.settings.base.PASSWORD_HASHERS[0]` is the subclass (import the module the way
  `test_prod_settings.py` does).
* `test_rehash_on_login`: under `override_settings(PASSWORD_HASHERS=["apps.accounts.hashers.SecureLearnArgon2PasswordHasher"])`,
  create a user whose `password` was made with stock `Argon2PasswordHasher` (t=2). After a successful
  `POST /auth/login/`, the stored hash contains `t=3` and `m=65536`.
* `test_timeouts`: settings values; a session whose `_sl_auth_at` is 8 h + 1 s old gets 401 on `/auth/me/`.
* `test_referrer_policy_header`: any API response has `Referrer-Policy: no-referrer`.
* `test_csrf_origin_present_no_referer_passes` / `test_csrf_origin_null_rejected`: with `csrf_client`,
  `secure=True` and a valid token, a POST with `HTTP_ORIGIN` = a trusted origin and no Referer succeeds;
  with `HTTP_ORIGIN="null"` it gets 403 `csrf_failed`. (These document D27.)
* `test_login_backoff`: 2 failed logins, then an immediate 3rd attempt gets 429 with `Retry-After` >= 1,
  for a known and an unknown e-mail alike (compare status, body and header names). After 5 failures,
  429 for the rest of the window (patch `time.time` / `timezone.now`, or override the settings).
* `test_ip_threshold`: 5 failures from one IP across 5 different e-mails, then the 6th e-mail gets 429.
* `test_success_does_not_reset_ip`.
* `test_reset_request_limit`: the 6th reset request in the window gets 429, for known and unknown e-mails.
* `test_strict_input.py`:
  * For each app, one write endpoint with an extra key `{"zzz": 1}` gets 400 with `fields.zzz == ["Unknown field."]`.
    Cover login, grade PATCH, assignment POST, announcement PATCH, DSR POST and grant POST.
  * A read-only key on write (for example `id` on assignment PATCH) gets 400.
  * Query allowlist: walk `django.urls.get_resolver()`; for every pattern under `api/v1/` whose view allows
    GET, build the URL (substitute `uuid.uuid4()` for converters and the first enum value for regex
    groups), request `?zzz=1` anonymously, and expect 400 `validation_error`. Also test `?status=A&status=B`
    on the gradebook (400), and `?status=BOGUS` on the grade queue (400).
  * `/api/v1/rbac/grants/not-a-uuid/revoke/` gets 404.

### Acceptance criteria

* All tests above pass. The three standard commands (section 0) are green.
* `grep -rn "class .*Serializer" backend/apps/*/serializers.py` shows no class that is not strict.
* `curl -skI https://localhost:8443/ | grep -i referrer-policy` prints `no-referrer` (after `docker compose up -d --build nginx`).
* Manual browser check of login and Turnstile recorded.

---------------------------------------------------------------------------------------------------

## WP3: Short-lived asymmetric JWT, rotating refresh token, device binding

**SRS:** M06-02 (refresh cookie attributes), M06-03, M06-04, M06-05, M06-06 (jti deny-list),
M08-02 (refresh rate limit), M10-01 (token revocations audited), constraint 2 (no web storage).

**Frozen-file approvals:** `backend/apps/accounts/models.py` (+ migration), `backend/apps/accounts/services/sessions.py`,
`backend/apps/accounts/middleware.py`, `backend/apps/core/authentication.py`, `backend/apps/core/testing.py`,
`backend/config/settings/{base,prod,dev,test}.py`, `backend/requirements.txt`, `frontend/src/lib/api.ts`,
`frontend/src/auth/AuthContext.tsx`, `docker-compose.yml`, `deploy/**`.

**New dependency:** `PyJWT` (2.10.1 or later; 2.10.0 has CVE-2024-53861) with the existing `cryptography`.

### Schema (approved)

Migration `accounts/0002_tokens.py`:
```python
class RevokeReason(models.TextChoices):
    LOGOUT = "LOGOUT"; USER = "USER"; PASSWORD = "PASSWORD"; MFA = "MFA"; ADMIN = "ADMIN"
    REFRESH_REUSE = "REFRESH_REUSE"; REFRESH_BINDING = "REFRESH_BINDING"; DEVICE_DRIFT = "DEVICE_DRIFT"
    SUPERSEDED = "SUPERSEDED"; ERASURE = "ERASURE"; RECOVERY = "RECOVERY"

class UserSession:                                        # table "sessions" = the token FAMILY
    session_key_hash = CharField(max_length=64, unique=True)   # RENAMED from refresh_token_hash (RenameField)
    device_hash = CharField(max_length=64, blank=True, default="")
    ua_family = CharField(max_length=64, blank=True, default="")
    last_refreshed_at = DateTimeField(null=True, blank=True)
    revoke_reason = CharField(max_length=32, blank=True, default="")   # CHECK: "" or a RevokeReason value

class RefreshToken(UUIDModel):                            # table "refresh_tokens"
    session = ForeignKey(UserSession, on_delete=CASCADE, related_name="refresh_tokens")
    token_hash = CharField(max_length=64, unique=True)    # SHA-256 hex of the raw cookie value
    generation = PositiveIntegerField()
    used_at = DateTimeField(null=True, blank=True)        # set when rotated; NULL = the current token
    access_jti = CharField(max_length=32)                 # jti of the access token issued with it
    access_expires_at = DateTimeField()
    rbac = ScopePaths(owner=("session__user_id",))
    # constraints: UniqueConstraint(session, generation); Index(session, used_at)
```
The data migration in the same file sets `revoked_at = now()`, `revoke_reason = "SUPERSEDED"` on every
open session (everyone signs in again once). Update every reference to `refresh_token_hash` in code
and tests (`services/auth.py:sync_registry_key`, `services/sessions.py`, `core/testing.py`, accounts and
administration tests). `SessionSerializer` must never output `session_key_hash`, `device_hash` or any
`RefreshToken` field except through the documented session list fields below.

### Settings

`base.py`:
```python
JWT_SIGNING_KEY = get_secret("JWT_SIGNING_KEY")                     # PEM, Ed25519 private key (PKCS#8)
JWT_PREVIOUS_PUBLIC_KEYS = get_secret("JWT_PREVIOUS_PUBLIC_KEYS", "")  # optional PEM bundle (rotation)
JWT_ISSUER = os.environ.get("JWT_ISSUER") or FRONTEND_ORIGIN
JWT_AUDIENCE = "securelearn-api"
JWT_ACCESS_TTL_SECONDS = int(os.environ.get("JWT_ACCESS_TTL_SECONDS", "600"))
JWT_LEEWAY_SECONDS = 10
REFRESH_COOKIE_NAME = "__Host-refresh_token"
REFRESH_COOKIE_SECURE = True
DEVICE_BINDING_IPV4_PREFIX = 24
DEVICE_BINDING_IPV6_PREFIX = 56
# REST_FRAMEWORK: DEFAULT_AUTHENTICATION_CLASSES = ["apps.core.authentication.SessionBoundJWTAuthentication"]
# DEFAULT_THROTTLE_RATES += {"refresh": "30/min"}
```
* `prod.py`: `JWT_SIGNING_KEY` is required. Load it with `cryptography`'s `load_pem_private_key`; anything
  other than an `Ed25519PrivateKey` raises `ImproperlyConfigured`. Require
  `60 <= JWT_ACCESS_TTL_SECONDS <= 900`. Keep `REFRESH_COOKIE_NAME = "__Host-refresh_token"`.
* `dev.py`: if no key is set, generate an ephemeral Ed25519 key at import (like the ephemeral SECRET_KEY)
  and log a warning. `REFRESH_COOKIE_NAME = "sl_refresh"`, `REFRESH_COOKIE_SECURE = False`.
* `test.py`: generate an ephemeral Ed25519 key at import. Keep the `__Host-` name (the test client ignores `Secure`).
* `deploy/scripts/init-secrets.sh`: `[ -s secrets/jwt_signing_key ] || openssl genpkey -algorithm ed25519 -out secrets/jwt_signing_key`.
  `docker-compose.yml`: add `jwt_signing_key` to `x-backend-secrets` and to top-level `secrets`.
  `deploy/compose/prod.yml`: nothing beyond inheriting. Add `deploy/vault/templates/jwt_signing_key.ctmpl`
  and the matching path in `policy-securelearn-app.hcl` / `agent.hcl`, following the existing templates.

### Services

**`apps/accounts/services/tokens.py`** (new):
* `kid_for(public_key) -> str`: RFC 7638 thumbprint, base64url (no padding) of
  `sha256(json.dumps({"crv": "Ed25519", "kty": "OKP", "x": b64url(raw_public)}, separators=(",", ":"), sort_keys=True))`.
* `signing_key()` returns `(kid, private_key)`; `verification_keys()` returns `{kid: public_key}` for the
  active key plus `JWT_PREVIOUS_PUBLIC_KEYS`. Both are cached per process.
* `issue_access_token(*, user, session_row, now=None) -> IssuedToken(token, jti, expires_at, expires_in)`:
  * Header: exactly `{"alg": "EdDSA", "typ": "at+jwt", "kid": kid}`.
  * Claims: exactly `iss`, `aud`, `sub` (user UUID str), `sid` (session row UUID str),
    `jti` (`uuid.uuid4().hex`), `iat`, `nbf` (= iat), `exp` = `min(iat + JWT_ACCESS_TTL_SECONDS, session_row.expires_at)`.
    **No** email, name, roles or permissions.
* `decode_access_token(token) -> dict`:
  * Reject (`TokenInvalid`) when: `len(token) > 4096`; the unverified header is not exactly the keys
    `{alg, typ, kid}`; `alg != "EdDSA"`; `typ != "at+jwt"`; `kid` is unknown. This also rejects
    `jku`/`jwk`/`x5u`/`x5c`/`crit` and `alg: none`.
  * Then `jwt.decode(token, key, algorithms=["EdDSA"], audience=JWT_AUDIENCE, issuer=JWT_ISSUER, leeway=JWT_LEEWAY_SECONDS, options={"require": ["iss", "aud", "sub", "sid", "jti", "iat", "nbf", "exp"]})`.
  * `jti` must match `^[0-9a-f]{32}$`; `sub` and `sid` must parse as UUIDs.
  * `ExpiredSignatureError` maps to `TokenExpired`; every other error maps to `TokenInvalid`.
* `deny_jti(jti, expires_at)`: `cache.set(f"jwt_deny:{jti}", 1, timeout=max(1, ceil(expires_at - now) + JWT_LEEWAY_SECONDS))`.
  `jti_denied(jti) -> bool`.

**`apps/accounts/services/device.py`** (new):
* `ua_family(ua: str) -> str` returns `"{browser}/{os}"`. Browser, first match wins: `Edg(e|A|iOS)?/` edge,
  `OPR/|Opera` opera, `Firefox/|FxiOS` firefox, `Chrome/|CriOS` chrome, `Safari/` safari, else other.
  OS: `Windows NT` windows, `iPhone|iPad|iPod` ios, `Mac OS X` macos, `Android` android, `CrOS` chromeos,
  `Linux` linux, else other. **Versions are ignored** (browser auto-updates must not count as drift).
* `network_prefix(ip: str | None) -> str`: IPv4 (including IPv4-mapped IPv6) gives the /24 network,
  IPv6 gives the /56, `None` gives `"unknown"`.
* `device_hash(request) -> str`:
  `salted_hmac("securelearn.device-binding.v1", f"{ua_family(UA)}|{network_prefix(request.client_ip)}", algorithm="sha256").hexdigest()`.

**`apps/accounts/services/sessions.py`** (changes):
* `start_session(request, user)` also stores `device_hash`, `ua_family` and `session_key_hash`.
* `issue_tokens(session_row, *, generation) -> (IssuedToken, refresh_raw)` (no request argument, so the test
  helper and the load-test command can call it): generates
  `refresh_raw = secrets.token_urlsafe(32)`, creates the `RefreshToken(token_hash=sha256(refresh_raw), generation, access_jti, access_expires_at)`
  row, and returns both values.
* `set_refresh_cookie(response, raw)`: `response.set_cookie(settings.REFRESH_COOKIE_NAME, raw, secure=settings.REFRESH_COOKIE_SECURE, httponly=True, samesite="Strict", path="/")`.
  No `domain`, no `max_age`/`expires` (browser-session cookie; the server enforces 8 h).
  `clear_refresh_cookie(response)`: `delete_cookie` with the same name, path and samesite.
* `revoke_sessions(queryset, reason) -> int`: inside `transaction.atomic()`, collect the ids of rows with
  `revoked_at IS NULL`, update `revoked_at = now` and `revoke_reason = reason`, then call `deny_jti` for
  every `RefreshToken` of those sessions with `access_expires_at > now`.
  `revoke_user_sessions(user, *, except_session_id=None, reason)` and `end_session(request, reason=LOGOUT)`
  use it. **Every** place that revokes sessions goes through it: `accounts/views.py` (password change and
  reset use `PASSWORD`, revoke-others and single delete use `USER`, `_mfa_changed` uses `MFA`, logout uses
  `LOGOUT`), `administration/views.py` (suspension uses `ADMIN`),
  `administration/management/commands/recover_account.py` (`RECOVERY`), `privacy/services.py:anonymise_user` (`ERASURE`).
  `SessionDetailView` must no longer write `revoked_at` directly.
* `session_state(request, user) -> "VALID" | "INVALID" | "DRIFT"` replaces `session_is_valid`. It fetches
  `device_hash` together with the existence check, and returns `DRIFT` when the stored hash is non-empty
  and differs from `device_hash(request)`.

**`apps/accounts/middleware.SessionPolicyMiddleware`**:
* On `INVALID`: unchanged (logout).
* On `DRIFT`:
  1. `revoke_sessions(that row, DEVICE_DRIFT)`;
  2. `record("auth.session.drift", request=request, actor=user, object_type="session", object_id=sid, outcome=Outcome.DENIED)`;
  3. `security_logger.warning(..., extra={"event": "session.drift"})`;
  4. `logout(request)`;
  5. for paths under `/api/`, return `JsonResponse(error_body("session_drift", "Your browser or network changed. Please sign in again.", rid), status=401)`.

### Authentication class

`apps/core/authentication.SessionBoundJWTAuthentication(SessionAuthentication)`, which replaces
`StrictSessionAuthentication` as the DRF default:
```python
def authenticate(self, request):
    if request.method not in SAFE_METHODS:
        self.enforce_csrf(request)                       # unchanged: login-CSRF protection
    header = get_authorization_header(request)
    session_user = getattr(request._request, "user", None)
    has_session = bool(session_user and session_user.is_authenticated and session_user.is_active)
    if not header:
        return None                                       # anonymous; protected views answer 401
    parts = header.split()
    if len(parts) != 2 or parts[0].lower() != b"bearer":
        raise TokenInvalid()
    claims = decode_access_token(parts[1].decode("ascii", "strict"))   # TokenExpired / TokenInvalid
    if jti_denied(claims["jti"]):
        raise TokenRevoked()
    if not has_session:
        raise SessionRequired()
    if claims["sub"] != str(session_user.pk) or claims["sid"] != request._request.session.get(SESSION_ROW_KEY):
        raise TokenSessionMismatch()
    return (session_user, claims)

def authenticate_header(self, request):
    return 'Bearer realm="api"'
```
* Exceptions are `AuthenticationFailed` subclasses (401) with `default_code`: `token_expired`, `token_invalid`,
  `token_revoked`, `session_required`, `token_session_mismatch`. Put them in `apps/core/authentication.py`.
* Audit `auth.token.rejected` (DENIED) for invalid, revoked and mismatch. **Not** for expired (normal traffic).
* Keep `StrictSessionAuthentication` in the file, unused, only if a test imports it; otherwise delete it.

### Endpoints (accounts)

| Endpoint | Access | Behaviour |
|---|---|---|
| `POST login/` (no-MFA success) and `POST login/mfa/totp/`, `login/mfa/webauthn/verify/` (success) | PUBLIC | After `finish_login`, call `issue_tokens(generation=0)`. The body adds `"access_token"`, `"token_type": "Bearer"`, `"expires_in"` to the existing keys, and the response sets the refresh cookie. The `mfa_required: true` response issues **nothing**. |
| `POST refresh/` | PUBLIC (`AllowAny`), CSRF enforced, `throttle_classes = [RefreshRateThrottle]` (this replaces the global anon/user throttles for this view; scope `refresh`, ident = SHA-256 of the session key when a session cookie is present, else client IP; defined in `accounts/throttles.py`) | See the algorithm below. 200: `{"access_token", "token_type": "Bearer", "expires_in"}` plus a rotated cookie. |
| `POST logout/` | SELF | `end_session(request, LOGOUT)`, then `clear_refresh_cookie`. 204. |
| `GET sessions/` | SELF | Item adds `ua_family`, `last_refreshed_at`. Never `device_hash`. |
| `DELETE sessions/{id}/` | SELF | Via `revoke_sessions(USER)`. If it is the current session, also clear the refresh cookie. |

**Refresh algorithm** (`RefreshView.post`, all inside the request transaction; failure paths **return** responses):
1. No authenticated Django session (`request._request.user` anonymous) or no refresh cookie: 401 `no_session`.
   **Not** counted by the limiter (anonymous SPA boots end here).
2. `attempts.retry_after([ip key, scope "refresh", threshold 5])` set: 429.
3. `row = RefreshToken.objects.select_for_update().select_related("session__user").filter(token_hash=sha256(cookie)).first()`.
4. `row is None`: `register_failure`, audit `auth.refresh` DENIED, 401 `refresh_invalid`, clear cookie.
5. `row.used_at is not None` (**reuse**): `revoke_sessions(row.session, REFRESH_REUSE)`, `logout(request)`,
   `register_failure`, audit `auth.refresh.reuse` DENIED (actor = the family's user, object = session id),
   `security_logger.warning(extra={"event": "token.refresh_reuse"})` (SIEM alert, M10-03), clear cookie,
   401 `refresh_reuse`.
6. `str(row.session_id) != request.session.get(SESSION_ROW_KEY)`: revoke `row.session` with
   `REFRESH_BINDING`, `register_failure`, audit DENIED, 401 `refresh_invalid`, clear cookie.
7. Family not active (revoked, `expires_at <= now`, user not ACTIVE): 401 `refresh_invalid`, clear cookie.
8. `session_state` is `DRIFT`: same handling as the middleware, 401 `session_drift`.
9. Otherwise: `row.used_at = now`; `issue_tokens(generation=row.generation + 1)`;
   `session.last_refreshed_at = now`; set the new cookie; 200. No audit row on success (volume).

**nginx:** add `location = /api/v1/auth/refresh/ { limit_req zone=api burst=20 nodelay; include .../security-headers.conf; include .../proxy-api.conf; }`
before the `/api/v1/auth/` block. The `auth` zone (10 r/min per IP) would break users behind a campus NAT.

**WAF:** in `deploy/waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` rule 10002, add
`ctl:ruleRemoveTargetByTag=OWASP_CRS;REQUEST_COOKIES:__Host-refresh_token` and
`ctl:ruleRemoveTargetByTag=OWASP_CRS;REQUEST_HEADERS:Authorization` (same reason as the session cookie:
matched values would be written to the logs).

### Test fixture

`apps/core/testing.login(client, user)`: after creating the session row (now with
`session_key_hash` and the device hash computed from the test client's defaults: empty UA,
`REMOTE_ADDR=127.0.0.1`), call `issue_tokens(generation=0)`, then
`client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")` and
`client.cookies[settings.REFRESH_COOKIE_NAME] = refresh_raw`. Return the row. Existing tests that
authenticate through `client_for` keep working. Tests that log in through the API must send the
returned `access_token`.

### Frontend

**`frontend/src/lib/api.ts`** (approved; replace the header comment accordingly):
* Module memory only: `let accessToken: string | null`, `let accessTokenExpiresAt = 0`. No web storage
  (the ESLint ban stays).
* `NO_BEARER` path patterns: `^/csrf/$`, `^/auth/login/`, `^/auth/password/reset/`, `^/auth/refresh/$`,
  `^/records/transcripts/(verify|public-keys)/$`. Every other path gets `Authorization: Bearer`.
* `TOKEN_ISSUERS`: `^/auth/login/$`, `^/auth/login/mfa/(totp|webauthn/verify|recovery)/$`, `^/auth/refresh/$`.
  On a 2xx from these, if the body has a string `access_token`, store it with
  `expiresAt = Date.now() + expires_in * 1000`, then **delete** `access_token`, `token_type` and
  `expires_in` from the object returned to callers.
* `export async function refreshAccessToken(): Promise<boolean>`: single-flight within the tab (shared
  promise). Across tabs it runs inside `navigator.locks.request('securelearn-refresh', ...)` when available,
  so two tabs never present the same refresh token at once. Inside the lock, if the token is already
  fresh (more than 30 s left), return true. Otherwise `POST /auth/refresh/` with the CSRF header and no
  bearer; on 200 store the token, on anything else call `clearAccessToken()` and return false.
* In `apiRequest`, for bearer paths: if there is no token or it expires within 30 s, `await refreshAccessToken()`
  first. On a 401, if not yet retried: call `refreshAccessToken()`; if that succeeds, retry once;
  otherwise `clearAccessToken()` and dispatch `UNAUTHENTICATED_EVENT`. Keep the CSRF retry.
* `export function clearAccessToken()`.
* `RequestOptions.headers?: { 'If-Match'?: string }`. Only these keys are copied (used by WP4).
* `export async function apiUpload<T>(path: string, form: FormData): Promise<T>`: POST, no `Content-Type`
  (the browser sets the boundary), CSRF plus bearer, same 401 handling. Used by WP2.
* `export async function apiDownload(path: string): Promise<void>`: GET with bearer, read a `Blob`, take
  the file name from `Content-Disposition` (`filename="..."`, sanitised to `[A-Za-z0-9._-]`, fallback
  `download`), `URL.createObjectURL`, click a temporary `<a download>`, then `revokeObjectURL`.
  Used by WP2 and WP4.

**`frontend/src/auth/AuthContext.tsx`:**
* On mount: `const ok = await refreshAccessToken()`. If ok, `refresh()` (GET `/auth/me/`); else status `anonymous`.
* `logout()`: POST `/auth/logout/`, then `clearAccessToken()` and `resetCsrfToken()`.
* Keep a module-level `lastSignOutReason`. Set it to `'drift'` when a 401 body code is `session_drift`.
  `LoginPage` shows "Your browser or network changed, so you were signed out for safety." once.

**`frontend/src/features/auth/SecurityPage.tsx`:** the sessions table shows `ua_family` and `last_refreshed_at`.

### Security requirements

* Signature algorithm pinned to EdDSA; any other `alg`, any key-in-header, and `none` are rejected
  before signature verification.
* A token is only accepted together with the matching live session cookie and registry row.
* Logout, password change/reset, MFA change, suspension, erasure and recovery invalidate outstanding
  access tokens **immediately** (registry check plus jti deny-list).
* The refresh cookie is never readable by JS, never stored in web storage, and only ever compared by hash.
* The private key never leaves `/run/secrets`. `kid` is derived from it, never configured separately.

### Tests

Backend, `apps/accounts/tests/test_tokens.py` and `test_refresh.py` (sign forged tokens with test keys built in the test):
* Login response has `access_token`. Its header is `alg=EdDSA`, `typ=at+jwt` and a `kid` equal to the
  thumbprint. The claims set is exactly {iss, aud, sub, sid, jti, iat, nbf, exp}, `exp - iat == 600`, no PII.
* With the session but without the bearer: protected endpoint gives 401. Bearer without the session
  (new client) gives 401 `session_required`. User A's token with user B's session gives 401 `token_session_mismatch`.
* Rejected, each 401: `alg:none`; HS256 signed with the public key bytes; RS256 with another key; a payload
  edited after signing; expired (`token_expired`); `nbf` in the future; wrong `iss`; wrong `aud`; missing
  `jti`; unknown `kid`; a header carrying `jku`.
* Refresh rotates (the new cookie differs from the old and the old row has `used_at` set). Replaying the old
  cookie gives 401 `refresh_reuse`, the family row is revoked with `REFRESH_REUSE`, the new refresh cookie
  is rejected too, the outstanding access token gets 401 `token_revoked`, and the audit row
  `auth.refresh.reuse` exists.
* Refresh cookie of family A with the session cookie of B gives 401 and A is revoked with `REFRESH_BINDING`.
* After logout: the access token gives 401 and the refresh gives 401. After password reset confirm:
  the tokens of other sessions give 401 immediately.
* Idle: delete the session from the cache, then refresh gives 401 `no_session`. Absolute: the token
  `exp` is never later than `session.expires_at`.
* Drift: a different UA family gives 401 `session_drift` and the row is revoked with `DEVICE_DRIFT`.
  A UA version change only (Chrome/120 to Chrome/121) is OK. Same /24 different host is OK; different /24 is drift.
* Cookie attributes on login: `__Host-refresh_token`, Secure, HttpOnly, SameSite=Strict, Path=/,
  no Domain, no Max-Age/Expires.
* CSRF still enforced: `csrf_client` POST with bearer but no token gives 403 `csrf_failed`.
* 5 invalid refresh cookies from one IP: the 6th gets 429. A request without a cookie (`no_session`)
  does not count.
* `test_prod_settings`-style: a missing key, an RSA key, or TTL 1200 each raise `ImproperlyConfigured`.

Frontend (`frontend/src/test/` or `features/auth/*.test.tsx`, mock `fetch`):
* The bearer is attached to `/auth/me/` but never to `/auth/login/`, `/auth/refresh/` or `/csrf/`.
* The login response token is captured and stripped from the returned data.
* A 401 triggers one refresh and one retry. Two concurrent 401s cause exactly one `/auth/refresh/` call.
* A failed refresh dispatches `sl:unauthenticated`.

### Acceptance criteria

* All tests pass. The three standard commands are green.
* `docker compose up -d --build`, then a browser login as a staff user with TOTP works. Reload the page:
  still signed in (silent refresh). DevTools Application tab shows no tokens in Local/Session Storage,
  the `__Host-refresh_token` cookie with HttpOnly, Secure and Strict, and Authorization headers on API calls.
* Two tabs open for 20 minutes with occasional clicks: no spurious logout.
* After 15 idle minutes, the next click lands on the login page.

---------------------------------------------------------------------------------------------------

## WP2: Coursework upload with validation, sandboxed storage and ClamAV quarantine

**SRS:** M02-01, M02-02, M02-03, M02-04, M01-03/M01-04 (RBAC/cohort on files), M08-01 (per-route size cap),
M10-01 (audit).

**Frozen-file approvals:** `backend/apps/assessment/models.py` (+ migrations), `backend/config/settings/{base,prod,dev,test}.py`,
`backend/apps/core/middleware.py` (BodySizeLimitMiddleware path exemption), `backend/Dockerfile`, `docker-compose.yml`,
`deploy/**`, `frontend/src/lib/api.ts` (only if WP3's helpers need a fix).

### Schema (approved)

Migration `assessment/0003_submission_files.py`:
```python
class ScanStatus(models.TextChoices):
    PENDING = "PENDING"; CLEAN = "CLEAN"; INFECTED = "INFECTED"

class SubmissionFile(UUIDModel):          # table "submission_files"; rows are never deleted by the app
    assignment = ForeignKey(Assignment, on_delete=PROTECT, related_name="files")
    student = ForeignKey(settings.AUTH_USER_MODEL, on_delete=PROTECT, related_name="submission_files")
    original_filename = TextField()       # display only; sanitised; never used in paths or headers
    extension = CharField(max_length=8)   # CHECK IN ('pdf','docx','zip')
    content_type = CharField(max_length=100)   # canonical type from the allowlist, never the client's string
    size_bytes = PositiveIntegerField()   # CHECK 0 < size_bytes <= 10485760
    sha256 = CharField(max_length=64)     # lowercase hex
    storage_name = UUIDField(unique=True, default=uuid.uuid4, editable=False)
    received_at = DateTimeField()         # server clock (R-TIME)
    is_late = BooleanField(default=False)
    scan_status = CharField(max_length=16, default=ScanStatus.PENDING)   # enum CHECK
    scan_signature = CharField(max_length=200, blank=True, default="")
    scanned_at = DateTimeField(null=True, blank=True)
    scan_attempts = PositiveSmallIntegerField(default=0)
    rbac = via_offering("assignment__offering", owner=("student_id",))
    # Index(assignment, student, received_at)
```
Postgres-only SQL in the same migration (RunSQL, vendor-gated, with a reverse):
* `ALTER TABLE submission_files ENABLE ROW LEVEL SECURITY;`
* SELECT policy: copy the **current** `submissions` SELECT policy from `apps/core/migrations/0002_rls_student_rule.py`
  and replace the table name (owner, or `submission.view` staff under the student rule).
* INSERT: `WITH CHECK (student_id = app_current_user_id() AND scan_status = 'PENDING' AND scanned_at IS NULL AND scan_signature = '' AND scan_attempts = 0)`
  (a row is born unscanned; a verdict only comes through the guarded UPDATE). UPDATE: `USING/WITH CHECK (student_id = app_current_user_id())`.
  The worker updates scan fields inside `rls_user(student_id)`. No DELETE policy.
* `CREATE FUNCTION submission_file_scan_counts() RETURNS TABLE(scan_status text, n bigint) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$ SELECT scan_status, count(*) FROM submission_files GROUP BY scan_status $$;`
* `CREATE FUNCTION pending_submission_file_refs(p_older_than_seconds integer) RETURNS TABLE(id uuid, student_id uuid) ... SELECT id, student_id FROM submission_files WHERE scan_status = 'PENDING' AND received_at < statement_timestamp() - make_interval(secs => p_older_than_seconds) ORDER BY received_at LIMIT 200`.
* A `BEFORE UPDATE` trigger `submission_files_guard`: `assignment_id`, `student_id`, `extension`, `content_type`,
  `size_bytes`, `sha256`, `storage_name`, `received_at` and `is_late` never change; `scan_status` may only move
  `PENDING` to `CLEAN` or `INFECTED`; `original_filename` may only become `'redacted'`. Web and worker share one DB role,
  so the owner's session can still set `scan_status = 'CLEAN'`; that alone never serves a file, because CLEAN has a
  second factor on disk (see `path_for`/`promote` below: only the worker moves a file into `clean/`).
* `known_submission_file_storage(p_names uuid[]) RETURNS SETOF uuid` (SECURITY DEFINER), used by the orphan cleanup.
* `REVOKE ALL ON FUNCTION ... FROM PUBLIC;` then grant EXECUTE to `lms_app` if the role exists (same DO-block pattern as core 0001).
* `deploy/postgres/pgaudit-grants.sql`: add `submission_files` to the object-audit grants, like `submissions`.

Update the `Submission` docstring ("Typed online answer (no uploads)") to say file uploads live in `SubmissionFile`.

### Settings

`base.py`:
```python
SUBMISSION_UPLOAD_ROOT = Path(os.environ.get("SUBMISSION_UPLOAD_ROOT", BASE_DIR / "var" / "uploads"))
SUBMISSION_UPLOAD_MAX_BYTES = 10 * 1024 * 1024
SUBMISSION_UPLOADS_PER_ASSIGNMENT = 5
UPLOAD_PATH_REGEX = r"^/api/v1/assessment/assignments/[0-9a-f-]{36}/files/$"
UPLOAD_MAX_REQUEST_BODY_BYTES = SUBMISSION_UPLOAD_MAX_BYTES + 256 * 1024
CLAMAV_HOST = os.environ.get("CLAMAV_HOST", "")
CLAMAV_PORT = int(os.environ.get("CLAMAV_PORT", "3310"))
CLAMAV_TIMEOUT_SECONDS = 60
AV_SCANNER = "apps.assessment.services.av.ClamdScanner"
# DEFAULT_THROTTLE_RATES += {"upload": "20/hour"}
```
* `prod.py`: `SUBMISSION_UPLOAD_ROOT` must be absolute; `CLAMAV_HOST` required; `AV_SCANNER` must equal
  `"apps.assessment.services.av.ClamdScanner"` (`ImproperlyConfigured` otherwise).
* `dev.py`: keeps the defaults (files stay PENDING without clamd; that is the fail-closed behaviour).
  Add `backend/var/` to `.gitignore`.
* Tests set `SUBMISSION_UPLOAD_ROOT` to `tmp_path` and `AV_SCANNER` to a fake, through a fixture in
  `apps/assessment/tests/conftest.py` (new).
* `BodySizeLimitMiddleware`: when `request.method == "POST"` and `re.fullmatch(settings.UPLOAD_PATH_REGEX, request.path)`,
  the limit is `UPLOAD_MAX_REQUEST_BODY_BYTES`; otherwise unchanged. Change the `FILE_UPLOAD_MAX_MEMORY_SIZE = 0`
  comment to say uploads stream to temp files on the `/tmp` tmpfs.

### Services (`backend/apps/assessment/services/`)

**`uploads.py`:**

Allowlist (the only types accepted):

| ext | canonical `content_type` | accepted declared part types | content checks |
|---|---|---|---|
| pdf | `application/pdf` | `application/pdf` | First 5 bytes `%PDF-`. `%%EOF` within the last 1024 bytes. Decode `#xx` name escapes, then reject if the raw bytes, or any inflated **object stream** (`/Type /ObjStm` after name decoding, or any stream whose `N G obj` header is not within the 64 KiB before it; total cap 20 MiB, ratio cap 200), contain the whole names `/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFile`, `/XFA`, `/AA`, `/RichMedia`, `/SubmitForm`, `/ImportData`, `/GoToE` or `/Encrypt` (active content). Action names live in dictionaries, which are raw or packed in object streams; page content, images and fonts are never inflated (an ordinary image-heavy PDF inflates to tens of MB). `/OpenAction` is **not** listed: LaTeX/hyperref (`/OpenAction [3 0 R /Fit]`) and LibreOffice write it in almost every PDF, and an OpenAction that runs code still needs one of the listed action names. |
| docx | `application/vnd.openxmlformats-officedocument.wordprocessingml.document` | same | Starts with `PK\x03\x04`. Valid zip (zip rules below). Contains `[Content_Types].xml` and `word/document.xml`. Reject duplicate part names; (case-insensitive) any entry named `*vbaProject.bin` or under `word/activeX/`; anything under `word/embeddings/` that is not `.xlsx`, `.docx` or `.pptx` (Word keeps every native chart's data there as an `.xlsx`; OLE `*.bin` objects and macro formats are refused); a `[Content_Types].xml` or `*.rels` part over 1 MiB (never read partly); `[Content_Types].xml` containing `macroEnabled` or `vbaProject`; any relationship whose `Type` contains oleObject, activeX or vbaProject (or whose target names vbaProject); and any `TargetMode="External"` relationship unless its `Type` attribute ends in `/relationships/hyperlink` or its target is a local template path `file:///X:\...` (Word records the template a document was made from). Remote templates, frames and images (`http(s)`, `\\host`, `file://host`) are refused with "Documents that load external content are not accepted". |
| zip | `application/zip` | `application/zip`, `application/x-zip-compressed` | Starts with `PK\x03\x04`; zip rules. |

Zip rules (never extract; read `infolist()` only): the end-of-central-directory entry count and size are checked **before** `ZipFile` parses the directory (more than 1000 entries, a directory over 2 MiB, or zip64 is refused); no entry name that is empty, starts with `/` or `\`, contains a backslash or a `..` segment, or starts with a drive letter; at most 1000 entries; the sum of `file_size` at most 100 MiB;
no entry with `compress_size > 0 and file_size / compress_size > 200`; no encrypted entry (`flag_bits & 0x1`).
Any `zipfile.BadZipFile` or `zipfile.LargeZipFile` is a rejection.

Filename rules:
* `original_filename` = basename after the last `/` or `\`, Unicode NFC, control characters removed,
  whitespace collapsed, at most 255 characters.
* Reject (400) an empty name, a NUL, or a name that does not end in exactly one allowlisted extension
  (compare the lowercased last suffix only; `x.exe.pdf` is a PDF and is content-checked as one).

Functions:
* `validate_upload(uploaded_file) -> ValidatedUpload(ext, content_type, size, sha256, original_filename)`.
  Streams in 64 KiB chunks for SHA-256 and size; `size == 0` or `size > SUBMISSION_UPLOAD_MAX_BYTES` gives 400.
  The declared part type must be in the allowlist row for the extension.
  Any failure: `ValidationError({"file": ["<reason>"]})` with a generic reason
  ("File type not allowed", "File content does not match its type", "Macro-enabled documents are not accepted",
  "PDFs with active content are not accepted", "Archive rejected", "File too large",
  "Documents that load external content are not accepted").
* `store(validated, uploaded_file) -> uuid`:
  1. create `ROOT/{files,clean,quarantine,orphans,tmp}` with mode 0700;
  2. write `ROOT/tmp/<uuid>.part` via `os.open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600)`, then `fsync`;
  3. `os.replace` to `ROOT/files/<uuid>` (no extension).
  The storage name is the model's `storage_name` (uuid4).
* **Two-factor CLEAN.** A file's folder is the second half of its verdict: `files/` (PENDING), `clean/` (moved there
  only by the scan worker after a CLEAN verdict), `quarantine/` (INFECTED). An UPDATE of `scan_status` (for example SQL
  injection running as the owner, whom RLS lets update the row) does not move the file, so it is never served.
* `path_for(row) -> Path`: CLEAN `ROOT/clean/<storage_name>` only; INFECTED `ROOT/quarantine/<storage_name>`; PENDING
  `ROOT/files/<storage_name>`, or `clean/` when a promotion was moved but its row update rolled back (the next scan
  completes it). `resolve()` it and assert `is_relative_to(ROOT.resolve())`.
* `promote(row)`: worker only, inside the verdict transaction before the row is saved: `os.replace` to `clean/`
  (from `files/`); `FileNotFoundError` if the file is in neither place (the row stays PENDING).
* `quarantine(row)`: `os.replace` to quarantine (from `files/` or a rolled-back `clean/`), then `chmod 0o400`.
* `submit_file(*, user, assignment, uploaded_file, request) -> SubmissionFile`. Rules, mirroring `submit_answer`:
  * ACTIVE STUDENT enrolment in the offering, else `PermissionDenied`;
  * offering OPEN, else 409;
  * no grade exists for (enrolment, ASSIGNMENT, assignment), else 409 "graded; locked";
  * fewer than `SUBMISSION_UPLOADS_PER_ASSIGNMENT` existing rows for (assignment, student), else 409;
  * `now > due_at` and a previous file exists: 409 (only a first late upload is allowed);
  * `is_late = now > due_at`.
  Order: validate, then `store()`, then create the row in `transaction.atomic()`. If the row creation fails,
  unlink the stored file. Then `transaction.on_commit(lambda: scan_submission_file.delay(str(row.id), str(user.pk)))`
  and `record("submission_file.upload", request=request, object_type="submission_file", object_id=row.pk)`.

**`av.py`:**
* `class ScannerUnavailable(Exception)`; `ScanResult = NamedTuple(verdict: Literal["CLEAN", "INFECTED"], signature: str)`.
* `class ClamdScanner`, `def scan_path(self, path) -> ScanResult`:
  * `CLAMAV_HOST` empty raises `ScannerUnavailable`.
  * TCP connect with timeout `CLAMAV_TIMEOUT_SECONDS`, send `b"zINSTREAM\0"`, then for each 64 KiB chunk
    `struct.pack("!I", len(chunk)) + chunk`, then `struct.pack("!I", 0)`. Read until `\0` (at most 4 KiB).
  * `stream: OK` is CLEAN. `^stream: (.+) FOUND$` is INFECTED, with the signature filtered to `[A-Za-z0-9._:-]`
    and at most 200 characters.
  * Anything else (including `INSTREAM size limit exceeded` and other `ERROR` replies), `OSError` or a timeout
    raises `ScannerUnavailable`.
* `get_scanner()` imports `settings.AV_SCANNER`.

**`tasks.py`** (assessment):
* `scan_submission_file(file_id, student_id, retry_on_outage=True)`: bound task, `acks_late=True`, `max_retries=12`; on
  `ScannerUnavailable` it calls `self.retry` with a 60 s doubling backoff capped at 1800 s (not when `retry_on_outage` is
  false). A cache lock `scan:{file_id}` (`cache.add`, 120 s) stops two workers scanning one file. Inside `rls_user(student_id)`:
  1. `select_for_update` the row; return if it is not PENDING;
  2. `scan_attempts += 1` (saved even when the scanner fails);
  3. CLEAN: `promote(row)`, then set status, `scanned_at`, audit `submission_file.scan_clean` (actor None, actor_role `SERVICE:scanner`);
  4. INFECTED: `quarantine(row)`, set status, signature and `scanned_at`, audit `submission_file.quarantine`
     (DENIED, `SERVICE:scanner`), `security_logger.warning(extra={"event": "upload.malware", "file_id": ..., "signature": ...})`;
  5. `ScannerUnavailable`: re-raise (status stays PENDING).
* Beat entry `assessment-rescan-pending` every 10 minutes: task `assessment.rescan_pending` calls
  `pending_submission_file_refs(300)` (Postgres; on SQLite a plain ORM query) and enqueues `scan_submission_file`
  for each row with `apply_async(..., (id, student, False), expires=540)`: a rescan task never retries itself, the next rescan is the retry.
* `manage.py rescan_pending_uploads` (new, in `apps/assessment/management/commands/`) does the same for operators and also
  **moves** orphaned files (stored in `files/`, no row, older than 1 h) to `orphans/` (mode 0400, never deleted: after a
  database restore "no row" can mean "row not restored yet"); stale `tmp/*.part` partial writes are deleted. `--no-cleanup`
  skips it; events `upload.orphan_moved` and `upload.partial_removed` carry ids only. `clean/` and `quarantine/` are
  never touched. Existence is checked through the SECURITY DEFINER function
  `known_submission_file_storage(uuid[])`, because RLS hides every row from a session without a user.

### Endpoints (`/api/v1/assessment/`)

| Endpoint | Permission | Behaviour |
|---|---|---|
| `POST assignments/{assignment_id}/files/` | `submission.create_own`, throttle `upload`, `parser_classes = [MultiPartParser]` | Multipart, exactly one part named `file` and no other fields (else 400). Reachability: `get_scoped(user, Assignment, "assignment.view_enrolled", pk=...)`. Override `initial()` to set `request._request.upload_handlers = [LimitedTemporaryFileUploadHandler(request._request)]` **before** `super().initial()` (DRF's CSRF check parses the body). The handler raises `StopUpload(connection_reset=True)` past `SUBMISSION_UPLOAD_MAX_BYTES`. `initial()` first refuses a request with no `Authorization: Bearer` (401) or no `X-CSRFToken` (403 `csrf_failed`), before any body is parsed or spooled. 201 receipt (below). |
| `GET assignments/{assignment_id}/files/mine/` | `submission.view_own` | Own files for the assignment, newest first. Receipt shape. |
| `GET assignments/{assignment_id}/files/` | `submission.view` | `get_scoped_staff(user, Assignment, "submission.view", pk=...)`, then the scoped `SubmissionFile` list: receipt shape plus `student: {id, full_name}`. Paginated. |
| `GET submission-files/{id}/` | `("submission.view", "submission.view_own")` | Scoped single receipt. Out of scope is 404. Staff path through `get_scoped_staff` (D25). |
| `GET submission-files/{id}/download/` | `("submission.view", "submission.view_own")` | Scoped as above. `scan_status != CLEAN` gives 409 `file_not_available` (staff attempts are also audited `submission_file.download` DENIED). Otherwise `FileResponse(open(path_for(row), "rb"), as_attachment=True, filename=f"submission-{row.id}.{row.extension}", content_type=row.content_type)` with headers `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cross-Origin-Resource-Policy: same-origin` (`Cache-Control: no-store` comes from middleware). Audit `submission_file.download`. **GET only: HEAD is 405.** |

No PUT, PATCH or DELETE routes exist for files (a test asserts 405).

Receipt shape:
```json
{"id": "...", "assignment_id": "...", "original_filename": "...", "extension": "pdf",
 "size_bytes": 12345, "sha256": "<64 hex>", "received_at": "<ISO 8601 UTC>", "is_late": false,
 "scan_status": "PENDING",
 "receipt": "SecureLearn receipt <id>: SHA-256 <hex> received <ISO 8601> UTC"}
```

Privacy (`apps/privacy/services.py`): the data export adds own `submission_files` metadata (receipt shape,
no content). `anonymise_user` sets `original_filename = "redacted"` on the user's files. The file content
is kept as an academic record (same legal basis as typed submissions); state this in a code comment.

### Infrastructure

* `backend/Dockerfile`, before `USER`: `RUN mkdir -p /var/lib/securelearn/uploads && chown 10001:10001 /var/lib/securelearn/uploads && chmod 700 /var/lib/securelearn/uploads`
  (a named volume inherits this ownership on first mount).
* `docker-compose.yml`:
  * Volume `uploads`, mounted at `/var/lib/securelearn/uploads` in **backend** and **worker**.
    `SUBMISSION_UPLOAD_ROOT=/var/lib/securelearn/uploads` in `x-backend-env`. `CLAMAV_HOST=clamav` on the worker only.
  * New internal network `scan: {internal: true}`. Worker networks `[data, egress, scan]`; the backend does
    **not** join `scan`. `CLAMAV_HOST=clamav` is set in `x-backend-env` for every backend-image service, because
    `prod.py` refuses to load without it; only the worker can reach clamd, because only it is on `scan`.
  * ClamAV is **two** services so that clamd has no internet route (a scanner that parses hostile files must not be
    able to call out). Both use image `clamav/clamav:1.4.7` (verified with `docker pull`):
    * `clamav` (clamd only, `CLAMAV_NO_FRESHCLAMD=true`): `networks: [scan]` only. `security_opt:
      [no-new-privileges:true]`, `cap_drop: [ALL]`, `cap_add: [SETUID, SETGID, CHOWN, FOWNER]` (the entrypoint chowns
      the volume and `/run/clamav`; `DAC_OVERRIDE` was tested and is not needed), `command: ["--foreground"]` (the image's
      `/init` then execs clamd directly; without it `/init` re-downloads the database whenever `main.cvd` is missing,
      e.g. after freshclam patched it into `main.cld`, which fails offline on a read-only root and crash-loops),
      `read_only: true`, `tmpfs: [/tmp, /run]`,
      volumes `clamav_db:/var/lib/clamav` and `./deploy/clamav/clamd.conf:/etc/clamav/clamd.conf:ro`,
      `pids_limit`, `mem_limit: 4g`, json-file log limits, `restart: unless-stopped`,
      `depends_on: freshclam: service_healthy`. Healthcheck: `echo PING | nc 127.0.0.1 3310` must answer `PONG`
      (not the image's `clamdcheck.sh`: it asks `localhost`, which resolves to `::1` while clamd listens on IPv4 only).
    * `freshclam` (`CLAMAV_NO_CLAMD=true`): `networks: [clamav_updates]`, a new outbound-only network used by nothing
      else (`database.clamav.net:443`); caps `[SETUID, SETGID, CHOWN, FOWNER, DAC_OVERRIDE]` (freshclam initialises
      as root in a clamav-owned directory), `read_only: true`,
      `tmpfs: ["/tmp", "/run", "/var/log/clamav:uid=100,gid=101,mode=0755"]` (freshclam drops to the clamav user before
      opening its log; a root-owned log tmpfs makes the first-download path fail), shares
      `clamav_db`, `pids_limit`, `mem_limit: 512m`, log limits, healthcheck `test -s /var/lib/clamav/main.cvd`
      (or `main.cld`). clamd reloads the database itself (`SelfCheck`); the freshclam container cannot notify it.
    * comment: clamd needs about 1.5 to 3 GB RAM; the first start downloads signatures (minutes). Uploads stay PENDING
      until clamd is healthy.
* `deploy/clamav/clamd.conf`: `Foreground yes`, `TCPSocket 3310`, `TCPAddr 0.0.0.0`, `StreamMaxLength 12M`,
  `MaxFileSize 12M`, `MaxScanSize 120M`, `MaxRecursion 10`, `MaxFiles 1000`, `ScanArchive yes`, `ScanOLE2 yes`,
  `ScanPDF yes`, `AlertOLE2Macros yes`, `AlertEncrypted yes`, `AlertEncryptedArchive yes`, `AlertEncryptedDoc yes`,
  `AlertExceedsMax yes`, `AlertBrokenExecutables yes`, `LogTime yes`, `User clamav`, `LocalSocket /tmp/clamd.sock`
  (the image entrypoint waits for that socket). **No `LogFile`**: in the foreground clamd logs to stderr, and a file path
  would need a writable log directory on the read-only root filesystem.
* `deploy/hardening/egress-allowlist.sh` and `docs/ops/hardening.md`: allow `database.clamav.net:443` for the freshclam
  container's network. `EGRESS_SUBNET` accepts several comma-separated subnets (`egress` and `clamav_updates`).
* nginx (`deploy/nginx/nginx.conf`), a regex location placed before `location /api/`:
  ```
  # a new zone next to the others: limit_req_zone $binary_remote_addr zone=upload:10m rate=10r/m;
  location ~ "^/api/v1/assessment/assignments/[0-9a-f-]{36}/files/$" {   # QUOTED: an unquoted {36} is a block opener
      client_max_body_size 11m;          # the ONLY route above 1 MB (SRS M02-02 10 MB file cap)
      client_body_timeout 60s;
      limit_req zone=upload burst=5 nodelay;
      include /etc/nginx/snippets/security-headers.conf;
      include /etc/nginx/snippets/proxy-api.conf;     # sets proxy_read_timeout 30s: do not repeat it (duplicate = nginx -t fails)
  }
  ```
  Prove it with `nginx -t` (a CI job runs it against the built image).
  Update the global `client_max_body_size 1m;` comment ("all routes except the upload route").
* ModSecurity (`docker-compose.yml` waf env): `MODSEC_REQ_BODY_LIMIT: "11534336"`,
  `MODSEC_REQ_BODY_NOFILES_LIMIT: "1048576"` (non-file bodies stay capped at 1 MB everywhere).
  New rules in the exclusions file (the Content-Type is lower-cased; multipart is allowed only as a POST to this route):
  ```
  SecRule REQUEST_HEADERS:Content-Type "@rx ^multipart/form-data" \
      "id:10005,phase:1,deny,status:415,log,msg:'multipart outside upload route',t:none,t:lowercase,chain"
      SecRule REQUEST_FILENAME "!@rx ^/api/v1/assessment/assignments/[0-9a-f-]{36}/files/$" "t:none"
  SecRule REQUEST_HEADERS:Content-Type "@rx ^multipart/form-data" \
      "id:10006,phase:1,deny,status:415,log,msg:'multipart with a method other than POST',t:none,t:lowercase,chain"
      SecRule REQUEST_METHOD "!@streq POST" "t:none"
  ```
  Test a PDF, a DOCX and a ZIP upload through `--profile waf`. Add a **narrow** exclusion (rule id plus this
  path) only for a proven false positive. Never disable `MULTIPART_STRICT_ERROR` checks.

### Frontend (`frontend/src/features/assessment/`)

* Student assignment view (`AssignmentPages.tsx`): new `FileUploadPanel`:
  * `<input type="file" accept=".pdf,.docx,.zip">`; client pre-checks (UX only) extension and size at most 10 MB.
  * Build `FormData` with `new File([file], file.name, {type: CANONICAL_TYPE[ext]})`, so OS MIME quirks do
    not matter (the server still checks everything).
  * `apiUpload(...)`; show the receipt (file name as text, size, SHA-256 in a monospace field, server time,
    late flag, scan status).
  * List own files with a "Download" button enabled only for CLEAN, and a "Refresh status" button.
    **No polling** (polling would defeat the idle timeout).
* Staff submissions page: a "Files" table (student, file name as text, size, received, late, status badge,
  SHA-256 truncated with a copy button, "Download" enabled only for CLEAN).
* Tests: oversize file blocked client-side; receipt rendered; staff Download disabled for PENDING/INFECTED.

### Security requirements

* The client file name never reaches a filesystem path, a response header or a log line.
* No file is served by nginx directly. Downloads happen only through the authorised endpoint, as an
  attachment, with nosniff and a sandbox CSP.
* Fail closed: a scanner error, timeout or misconfiguration leaves the file PENDING and not downloadable.
* Quarantined files are kept read-only for incident analysis and are never served.
* Staff reach is exactly the existing `submission.view` scope, including D25 (no access to an offering you study in).

### Tests (`apps/assessment/tests/test_api_files.py`, with a fake scanner fixture: EICAR string means INFECTED, a raised `ScannerUnavailable` means outage)

* Happy path: PDF, DOCX and ZIP give 201 with the correct `sha256` and `received_at` from the server. The file
  exists at `ROOT/files/<storage_name>` with no extension and mode 0600. No file anywhere carries the client name.
* Rejected (400): `.exe`; a `.pdf` whose content is a ZIP; a `.docx` with the declared type `application/pdf`;
  DOCX with `vbaProject.bin`; PDF containing `/JavaScript`; an encrypted zip; a zip bomb (ratio > 200);
  more than 1000 entries; 0 bytes; 10 MiB + 1 byte (400 or 413); an extra multipart field; two files.
* Rules: no enrolment gives 403/404; a CLOSED offering gives 409; graded gives 409; the 6th upload gives 409;
  a late first upload gets `is_late=true`; a late second upload gives 409.
* Scan: CLEAN after the task, then download returns 200 with `Content-Disposition: attachment; filename="submission-<id>.pdf"`,
  `X-Content-Type-Options: nosniff` and a CSP containing `sandbox`. EICAR: status INFECTED, the file moved to
  `quarantine/`, download 409, the audit row `submission_file.quarantine` exists. Outage: status stays PENDING
  and the task raises for retry; download is 409 for both the owner and the instructor.
* Access: another student gets 404; the instructor of another offering gets 404; the HOD of the department
  is OK; a user who is a student in the offering and also holds a DEPARTMENT instructor grant gets 404 (D25);
  anonymous gets 401.
* Body cap: `BodySizeLimitMiddleware` lets an 11 MB `Content-Length` through on the upload path and still
  gives 413 on `/api/v1/auth/login/`.
* No PUT/PATCH/DELETE routes (405).
* Postgres only (`postgres_only` fixture): with `rls_user(other_student)`, `SubmissionFile.objects.count()` is 0.

### Acceptance criteria

* Tests green on SQLite and Postgres; frontend green.
* `docker compose up -d --build` with clamav healthy. In a browser, a student uploads a PDF: the receipt
  shows SHA-256 and server time; after the scan the status is CLEAN and the instructor can download.
  Uploading the EICAR test file (as `eicar.zip`, zipped) ends INFECTED, and the worker log shows
  `upload.malware`. Windows Defender quarantines EICAR on the host, so create the file inside a container
  or a Defender-excluded folder.
* `docker compose stop clamav`, then upload: the file stays PENDING and download gives 409. Restart clamav:
  within 10 minutes it becomes CLEAN.
* `curl` a 12 MB body to the upload route: 413 from nginx. A 2 MB JSON body to any other route: 413.

---------------------------------------------------------------------------------------------------

## WP4: MFA recovery codes, grade ETags, transcript exports, signed transcripts, CISO dashboard

**SRS:** M01-06 (recovery codes), M03-04 (ETag), M04-01 (CSV/PDF), M04-02 (signed and QR), M10-02 (dashboard).

**Frozen-file approvals:** `backend/apps/accounts/models.py`, `backend/apps/assessment/models.py`,
`backend/apps/records/models.py` (+ migrations each), `backend/config/settings/{base,prod,test}.py`,
`backend/requirements.txt`, `docker-compose.yml`, `deploy/scripts/init-secrets.sh`, `deploy/backup/*.sh`.

**New dependencies:** `fpdf2` (PDF; pulls Pillow, fontTools, defusedxml), `segno` (QR, no dependencies).
Bundle `DejaVuSans.ttf` and `DejaVuSans-Bold.ttf` with their LICENSE in `backend/apps/records/fonts/`
(non-Latin student names).

### 4a. Recovery codes (accounts)

Schema `accounts/0003_recovery_codes.py`:
```python
class MfaRecoveryCode(UUIDModel):            # table "mfa_recovery_codes"
    user = ForeignKey(User, on_delete=CASCADE, related_name="recovery_codes")
    code_hash = CharField(max_length=256)    # Argon2id encoded string (RecoveryCodeHasher)
    used_at = DateTimeField(null=True, blank=True)
    rbac = ScopePaths(owner=("user_id",))
    # Index(user, used_at)
```
* `apps/accounts/hashers.py`: `class RecoveryCodeHasher(Argon2PasswordHasher): time_cost = 2; memory_cost = 19456; parallelism = 1`.
  Use `RecoveryCodeHasher().encode(code, RecoveryCodeHasher().salt())` and `.verify(code, encoded)`
  directly. It is **not** added to `PASSWORD_HASHERS`.
* `apps/accounts/services/recovery.py`:
  * `generate(user) -> list[str]`: 10 codes, each from `secrets.token_bytes(10)` encoded as 16 Crockford
    base32 characters (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`), displayed `XXXX-XXXX-XXXX-XXXX`.
    In one transaction, delete all of the user's existing rows and insert 10 new ones.
  * `normalise(raw) -> str | None`: uppercase; remove spaces and `-`; map `I`/`L` to `1` and `O` to `0`;
    must be exactly 16 characters of the alphabet, else None.
  * `consume(user, raw) -> bool`: `select_for_update` the unused rows, verify each (at most 10), set `used_at`
    on the match. Single use is guaranteed by the row lock.
  * `remaining(user) -> int`.
* Endpoints:

| Endpoint | Access | Behaviour |
|---|---|---|
| `GET mfa/recovery-codes/` | SELF | `{"remaining": n, "generated_at": iso or null}` |
| `POST mfa/recovery-codes/` | SELF, throttle `auth` | Body `{password}` (StrictSerializer). Step-up through `_reauth_failure`. Requires `user.mfa_enabled` (else 409). Returns `{"codes": [...10]}` exactly once. Audit `mfa.recovery_codes.generate`. Security e-mail kind `recovery_codes_generated` (add to `notifications`; never put the codes in the mail). |
| `POST login/mfa/recovery/` | PUBLIC (pre-auth), throttle `auth` | Body `{code}`. `preauth_user`, attempt limiter (WP1 keys); `normalise` (None counts as a failure); `consume`; failure goes through `_MfaLoginView.failed`; success goes through `_MfaLoginView.succeeded` (this marks the session MFA-verified per D37 and issues tokens per WP3). Audit `auth.mfa.recovery`. E-mail kind `recovery_code_used`. |

* `LoginView`: when it lists `methods`, append `"recovery"` if `remaining(user) > 0`.
* `FactorDetailView` (delete): when the last factor is removed (students only), delete the recovery codes.
* Frontend:
  * `SecurityPage.tsx` gets a "Recovery codes" card: remaining count and "Generate new codes" (password
    prompt). Show the codes once in a `<pre>` with "Copy" (`navigator.clipboard.writeText`) and "Download .txt"
    (Blob, client-side only). Never store them.
  * `LoginMfaPage.tsx` gets a "Use a recovery code" form when `methods` includes `recovery`.
* Tests:
  * Generating returns 10 distinct codes in the right format; stored hashes are Argon2id `m=19456,t=2`;
    no raw code appears in the DB or the audit table.
  * Login with a code succeeds once; the same code again fails.
  * Lowercase and space-separated input is accepted.
  * 5 wrong codes drop pre-auth (existing rule).
  * Generating requires the password and an MFA-enabled account.
  * Regenerating invalidates the old codes.
  * A recovery-code login can then bind a new TOTP factor without an enrolment code (D26).

### 4b. Grade ETag / If-Match (assessment)

* Schema `assessment/0004_grade_version.py`: `Grade.version = PositiveIntegerField(default=1)`.
* `services/grading.py`: every function that saves a `Grade` sets `grade.version += 1` (rows are already
  locked by `_lock`) and includes `"version"` in `update_fields`. That covers `edit_draft`, `submit_grade`,
  `approve_grade`, `return_grade`, `publish_grade` and the score change in `decide_change_request`.
  `enter_grade` creates version 1.
* `services/errors.py`: `PreconditionFailed(APIException)` with status 412 and code `precondition_failed`;
  `PreconditionRequired(APIException)` with status 428 and code `precondition_required`.
* `GradeSerializer` and `MyGradeSerializer` output `version`.
* `GradeDetail`:
  * Add `GET` (`grade.view`, `get_scoped_staff` read). Response: grade JSON plus header `ETag: "<version>"`.
  * `PATCH` requires `If-Match`:
    * missing, or `*`: 428;
    * a weak tag (`W/`) never matches;
    * parse a comma-separated list of quoted strong tags; the expected version comes from them;
    * pass `expected_version` into `edit_draft`, which compares it **after** `_lock()`; a mismatch raises 412,
      with message "This grade was changed by someone else. Reload it and try again.";
    * success: response header `ETag` with the new version.
  * `required_permissions` gets `"GET": "grade.view"`.
* Frontend `GradePages.tsx`: on edit, send `headers: {'If-Match': '"' + grade.version + '"'}`. On 412, show the
  message and reload the gradebook.
* Tests:
  * GET returns the ETag.
  * PATCH without `If-Match` gives 428; a stale version gives 412 and the score is unchanged with no history row;
    the correct version gives 200 with a new ETag of version + 1.
  * Two clients PATCH with the same version: the second gets 412.
  * Each transition increments the version.
  * A weak ETag gives 412.

### 4c. Transcript CSV and PDF (records)

| Endpoint | Permission | Behaviour |
|---|---|---|
| `GET my/transcript/csv/` | `transcript.view_own`, throttle `export` | Rows from `build_transcript(request.user, scoped enrolments)`. Header `term,course_code,course_title,credits,score,passed`, written through `services.to_csv` (CSV injection neutralised). Response `text/csv; charset=utf-8`, `Content-Disposition: attachment; filename="transcript-YYYYMMDD.csv"`. Audit `transcript.export` with `object_type="transcript.csv"`, `object_id` = the user id. |
| `GET my/transcript/pdf/` | `transcript.view_own`, throttle `export` | Issues a signed transcript (4d), renders the PDF, `application/pdf`, attachment `transcript-YYYYMMDD.pdf`. Audit `transcript.export` with `object_type="transcript.pdf"`, `object_id` = the issued transcript id. |

* Scope: strictly the requesting student (no `user_id` parameter exists).
* PDF layout (`apps/records/pdf.py`, fpdf2, A4 portrait, DejaVu fonts):
  1. Title "SecureLearn LMS - Academic Transcript"; student full name; student id; issued at (UTC).
  2. Table: Term, Code, Title, Credits, Score, Result (Pass/Fail); totals: credits passed, pass mark.
  3. Signature block: Transcript ID, SHA-256 (hex), Key ID, Signature (base64url, wrapped), the line
     "Verify at <FRONTEND_ORIGIN>/verify-transcript", and a QR code (segno, error level M, about 30 mm)
     encoding `f"{FRONTEND_ORIGIN}/verify-transcript#id={id}&h={sha256}"`.
  Use only `cell`/`multi_cell`/`image`; **never** `write_html`. Long cells wrap (never truncate) so every line can be
  compared with the verifier page. The issuer is printed, and the canonical payload is embedded with
  `pdf.embed_file(bytes=..., basename="transcript.json")` (amendment after the WP4 security review).
  * Key rotation: `TRANSCRIPT_PREVIOUS_PUBLIC_KEYS` (PEM bundle of retired Ed25519 public keys, validated in
    `prod.py`, never the JWT key); `verify` looks the `kid` up across current and retired keys and
    `public-keys/` lists all of them. Revocation by kid = removing the key from the bundle (`docs/ops/key-rotation.md`).
  * `issued_transcripts` is guarded by a Postgres trigger: only `revoked_at` NULL to a timestamp may change; DELETE is refused.

### 4d. Ed25519-signed transcripts (records)

* Schema `records/0001_issued_transcripts.py` (records gets its first model; update the module docstring):
```python
class IssuedTranscript(UUIDModel):           # table "issued_transcripts"
    student = ForeignKey(settings.AUTH_USER_MODEL, on_delete=PROTECT, related_name="issued_transcripts")
    payload = TextField()                    # canonical JSON (UTF-8 text), exactly the signed bytes
    sha256 = CharField(max_length=64)
    signature = TextField()                  # base64url, no padding
    kid = CharField(max_length=64)
    issued_at = DateTimeField()
    revoked_at = DateTimeField(null=True, blank=True)
    rbac = ScopePaths(owner=("student_id",))
```
* Settings: `TRANSCRIPT_SIGNING_KEY = get_secret("TRANSCRIPT_SIGNING_KEY")`, an Ed25519 PEM.
  * `prod.py` requires it, requires it to be Ed25519, and requires it to differ from `JWT_SIGNING_KEY`.
  * `test.py`/`dev.py`: ephemeral key.
  * `init-secrets.sh`: `openssl genpkey -algorithm ed25519 -out secrets/transcript_signing_key`.
  * Compose: add the secret to the backend only. To keep it out of the worker, split the secrets anchor
    or list it on `backend` explicitly.
  * Vault template as in WP3.
* `apps/records/signing.py`:
  * `canonical(obj) -> bytes` = `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`.
  * `issue(subject, transcript_dict) -> IssuedTranscript`. Payload =
    `{"v": 1, "type": "securelearn.transcript", "transcript_id", "issuer": JWT_ISSUER, "issued_at": "<ISO Z>", "student": {"id", "full_name"}, "pass_mark", "rows": [...], "credits_passed"}`.
    Decimals stay the strings `build_transcript` already returns. Sign with the transcript key; `kid` is the
    RFC 7638 thumbprint (reuse `tokens.kid_for`).
  * `verify(row) -> bool`: recompute the SHA-256 of `payload.encode()`, compare it with `row.sha256`
    (`hmac.compare_digest`), and verify the signature with the public key for `row.kid`.
* Endpoints:

| Endpoint | Access | Behaviour |
|---|---|---|
| `POST transcripts/verify/` | PUBLIC (`AllowAny`, reviewed exception; CSRF enforced), throttle scope `verify` = `30/hour` per IP | Body `{transcript_id: uuid, sha256: ^[0-9a-f]{64}$}` (StrictSerializer). Always 200. Valid when the row exists, is not revoked, `compare_digest(body.sha256, row.sha256)` holds and `verify(row)` holds. Then `{"valid": true, "transcript_id", "issuer", "issued_at", "student_id", "student_name", "pass_mark", "rows": [{term, course_code, course_title, credits, score, passed}], "credits_passed", "kid"}` (the signed content, so the reader can compare every line with the document; the page tells them to); otherwise `{"valid": false}`. Throttle is keyed on the network prefix (IPv4 as-is, IPv6 /64). Audit `transcript.verify` (SUCCESS always; DENIED at most once per network prefix per minute; `object_id` = transcript_id). |
| `GET transcripts/public-keys/` | PUBLIC | `{"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "...", "alg": "EdDSA", "use": "sig"}]}` (transcript keys only, never the JWT key). |

* `privacy.services.anonymise_user`: set `revoked_at = now` on the user's issued transcripts (verification
  then answers `valid: false`). Keep the payload (signed record) under the academic-record retention basis
  and note this in a code comment.
* Frontend: `MyTranscriptPage.tsx` gets "Download CSV" and "Download signed PDF" (`apiDownload`). New public
  route `/verify-transcript` (records feature, access `'public'`): read `id` and `h` from `window.location.hash`
  (validate UUID and 64 hex), POST verify, show valid or invalid with the issued date and name.
* Tests:
  * CSV: scoped to self; injection neutralised; audited.
  * PDF: starts with `%PDF-`; an `IssuedTranscript` row is created; the signature verifies with the public key
    from `public-keys/`.
  * Verify: the response `rows` equal the signed payload rows; valid for a correct pair; invalid for a wrong hash, an unknown id, a revoked row, and a
    tampered `payload` (edit the row in the DB).
  * Throttle scope present.
  * Another student cannot reach these endpoints for someone else (no such route).
  * `prod.py` refuses a transcript key equal to the JWT key.

### 4e. CISO security dashboard (audit)

* `GET /api/v1/audit/dashboard/`, permission `audit.view`, `allowed_query_params = {"hours"}`, `hours` in
  {1, 24, 168} (default 24; anything else is 400). Response:
```json
{"generated_at": "...", "window_hours": 24,
 "failed_logins": {"total": 0, "lockouts": 0, "by_hour": [{"hour": "...", "count": 0}], "spike": false, "spike_threshold": 10},
 "active_sessions": {"count": 0, "users": 0},
 "rbac_denials": {"total": 0, "top_actions": [{"action": "...", "count": 0}]},
 "token_events": {"refresh_reuse": 0, "device_drift": 0, "tokens_rejected": 0},
 "uploads": {"pending": 0, "clean": 0, "infected": 0},
 "backups": {"dump": {"last_ok_at": null, "status": "UNKNOWN"}, "restore_test": {"last_ok_at": null, "status": "UNKNOWN"}}}
```
* Definitions, all from `AuditLog` rows with `ts >= now - window` unless stated otherwise:
  * `failed_logins.total`: action in (`auth.login`, `auth.mfa`, `auth.mfa.recovery`) with outcome DENIED.
    `lockouts`: action `auth.lockout`. `by_hour`: hourly buckets for the window, capped at the last 24 buckets.
  * `spike`: last-hour count > `max(10, 3 * mean hourly count over the rest of the window)`;
    `spike_threshold` is that number.
  * `active_sessions`: `UserSession` with `revoked_at` NULL, `expires_at > now`, and
    `Coalesce(last_refreshed_at, created_at) > now - 15 min`. `users` is the distinct user count.
  * `rbac_denials`: outcome DENIED and action not starting with `auth.`; `top_actions` is the top 5.
  * `token_events`: counts of `auth.refresh.reuse`, `auth.session.drift` and `auth.token.rejected`.
  * `uploads`: `submission_file_scan_counts()` on Postgres (the SECURITY DEFINER function from WP2; RLS would
    otherwise hide the rows from the auditor); a plain ORM aggregate on SQLite. All time, not windowed.
  * `backups` (all time):
    * dump: the latest `backup.dump.ok` / `backup.dump.failed` row. If the latest row is failed: `FAILED`.
      If the last ok is within 26 h: `OK`. If it is older: `STALE`. If there is none: `UNKNOWN`.
    * restore_test: the same, from `backup.restore_test.*`, with a 35-day threshold.
  * Audit `audit.dashboard.view`.
* `manage.py record_backup_event --kind {dump,base,restore_test} --status {ok,failed} [--sha256 HEX64]`
  (new, in `apps/audit/management/commands/`, approved). It calls
  `record(f"backup.{kind}.{status}", actor=None, actor_role="SERVICE:backup", object_type="backup", object_id=sha256 or "", outcome=SUCCESS if ok else ERROR)`.
  Strict argument validation.
* Backup scripts:
  * `deploy/backup/pg-dump-nightly.sh`: on success, `dc exec -T backend python manage.py record_backup_event --kind dump --status ok --sha256 "$sum"`;
    `trap` on ERR does the same with `--status failed`. A failure to record must not fail the backup:
    `|| log "WARNING could not record backup event"`.
  * `base-backup.sh`: likewise with `--kind base`.
  * `restore.sh` (default scratch-DB test mode): `--kind restore_test --status ok` after verification passes.
* Frontend: `features/audit/SecurityDashboardPage.tsx`, route `/audit/dashboard`, access
  `{anyPermission: ['audit.view']}`, nav item "Security dashboard". Cards for each block, a status badge for
  backups, a plain CSS bar list for `by_hour` (no chart library), and a window selector. Refresh is manual.
* Tests:
  * 401 anonymous; 403 student and instructor; 200 for auditor and sysadmin.
  * Counts correct for seeded audit rows (create rows directly).
  * The spike flag flips.
  * Backup status OK, STALE, FAILED and UNKNOWN from seeded rows.
  * `hours=5` gives 400.
  * `record_backup_event` rejects a bad kind or a bad sha256.

### Acceptance criteria (WP4)

All tests green on SQLite and Postgres; frontend green. Browser demo works for: generating recovery codes
and signing in with one; a stale grade edit showing the 412 message; downloading CSV and PDF; scanning the
QR code from the PDF to open `/verify-transcript` showing valid; the dashboard showing data as the auditor.

---------------------------------------------------------------------------------------------------

## WP5: Ops and test tooling

**SRS:** M09-03 (load baseline), constraint 4 (seed and OpenAPI/Postman), M09-02 (AES-256 backups), M01-06
(staff can log in with TOTP for the oral defence).

**Frozen-file approvals:** `backend/config/settings/{base,prod,dev,test}.py`, new `backend/config/settings/{demo,schema}.py`,
`backend/apps/core/management/commands/seed_demo.py`, new commands in `backend/apps/core/management/commands/`,
`backend/apps/core/demo.py`, `backend/requirements-dev.txt`, `deploy/**`, `docker-compose.yml`.

**New dependency (dev only):** `drf-spectacular` in `requirements-dev.txt`.

### 5a. Demo settings and TOTP pre-enrolment (D39)

* `base.py`: `DEMO_TOOLS_ENABLED = False`. `dev.py` and `test.py`: True. `prod.py`: `DEMO_TOOLS_ENABLED = False`
  as a literal, never from the environment.
* `config/settings/demo.py`: `from .prod import *` (so every prod check, including the 900 s TTL cap on
  `JWT_ACCESS_TTL_SECONDS`, runs unchanged), then `DEMO_TOOLS_ENABLED = True`. Raise `ImproperlyConfigured`
  unless `urlsplit(FRONTEND_ORIGIN).hostname in {"localhost", "127.0.0.1"}`. Demo-only overrides are read
  from **separate** env names that `prod.py` never reads:
  * `DEMO_JWT_ACCESS_TTL_SECONDS`: if set, it must be an int in 60..3600 (D41), else `ImproperlyConfigured`;
    it replaces `JWT_ACCESS_TTL_SECONDS`.
  * `DEMO_THROTTLE_ANON`, `DEMO_THROTTLE_USER`: if set (DRF rate strings such as `1000/min`), they replace
    `REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]["anon"]` / `["user"]`. Copy the dict; do not mutate prod's.
* `apps/core/demo_guard.py` (new): `require_demo_tools()` raises `CommandError` unless
  `settings.DEMO_TOOLS_ENABLED` **and** the FRONTEND_ORIGIN host is localhost/127.0.0.1.
* `seed_demo` changes:
  * Gate with `require_demo_tools()` (keep the existing `--allow-non-debug` path only if it also passes the guard).
  * Make it idempotent and deterministic: fixed e-mails (existing), `random.seed(20261213)` for any generated
    data, and get-or-create everywhere.
  * Add accounts `dast_lockout@demo.securelearn.invalid` (student, used by the WP6 brute-force test) and
    `student_third` (a third student for IDOR tests).
  * Flag `--totp`: for each staff key (sysadmin, registrar, hod_cs, instructor_cs, instructor_math, auditor),
    create a TOTP `MfaFactor` and set `mfa_enabled=True`. The secret is
    `base64.b32encode(hmac.new(DEMO_TOTP_SEED.encode(), email.encode(), "sha256").digest()[:20]).decode()`,
    where `DEMO_TOTP_SEED` comes from the environment and is required (no default).
  * Print one line per staff account: e-mail, TOTP secret, and the `otpauth://` URI
    (issuer `SecureLearn-Demo`). Audit `mfa.totp.enrol` with actor None, actor_role `SERVICE:demo-seed`,
    object = user. Skip accounts that already have a factor.
* Command for the README: `docker compose run --rm -e DJANGO_SETTINGS_MODULE=config.settings.demo -e DEMO_PASSWORD -e DEMO_TOTP_SEED migrate python manage.py seed_demo --allow-non-debug --totp`.
* Tests:
  * `seed_demo` refuses under prod settings, and under demo settings with a non-localhost origin.
  * It is idempotent (run twice: same user count, the factor is not duplicated).
  * `--totp` produces a secret that `pyotp` verifies, and the same secret for the same seed.
  * `demo.py` refuses a non-localhost origin.

### 5b. Load test (M09-03)

* Split the nginx `limit_req_zone` lines into `deploy/nginx/rate-limits.conf`, included from `http {}`
  (Dockerfile copies it to `/etc/nginx/snippets/`). Same values as now.
* `deploy/loadtest/rate-limits.loadtest.conf`: the same zone names, with rates `api 2000r/s` and `auth 600r/m`.
* `deploy/compose/loadtest.yml` overlay:
  * mounts that file over `/etc/nginx/snippets/rate-limits.conf:ro`;
  * runs backend and worker with `DJANGO_SETTINGS_MODULE=config.settings.demo`, `DEMO_THROTTLE_ANON=2000/min`
    and `DEMO_THROTTLE_USER=1000/min`. All 500 VUs share one source IP, and `GET /csrf/` is an anonymous call
    (30/min per IP in prod);
  * adds service `k6`: image `grafana/k6:<pinned 1.x tag>`, `networks: {edge: {ipv4_address: 172.31.250.10}}`,
    volumes `./loadtest:/scripts:ro` and `./docs/evidence/loadtest:/out`, profile `loadtest`.
* `seed_loadtest --students 500` (demo-gated): creates `loadtest-0001..0500@loadtest.securelearn.invalid`,
  ACTIVE, with STUDENT grants, enrolled in the demo offerings, and an unusable password.
* `mint_loadtest_sessions --count 500 --ip 172.31.250.10 --user-agent "SecureLearn-k6/1.0"` (demo-gated):
  for each load-test student it creates a Django cache session (`django.contrib.sessions.backends.cache.SessionStore`)
  holding `_auth_user_id`, `_auth_user_backend` (`django.contrib.auth.backends.ModelBackend`),
  `_auth_user_hash` (`user.get_session_auth_hash()`), `_sl_sid` and `_sl_auth_at`. It also creates a registry
  row whose `device_hash` and `ua_family` are computed from the given UA and IP (factor the hash
  computation in `services/device.py` so it accepts `(ua, ip)` as well as a request), and a `RefreshToken`
  with generation 0, `access_jti = uuid4().hex` and `access_expires_at = now` (no access token is actually
  issued; k6 refreshes first). It prints a JSON array `[{"session": "...", "refresh": "..."}]` to stdout.
  The output goes to `loadtest/out/sessions.json`; `loadtest/out/` is in `.gitignore`.
* `loadtest/k6/exam-peak.js`:
  * Options: scenario `ramping-vus` 0 to 500 over 2 min, hold 500 for 5 min, down over 1 min.
    `insecureSkipTLSVerify: true` (local self-signed only). `userAgent: 'SecureLearn-k6/1.0'`.
  * Per VU, once:
    1. set the cookies `__Host-sl_session` and `__Host-refresh_token` from `sessions.json[__VU-1]` for `https://nginx:8443`;
    2. `GET /api/v1/csrf/`;
    3. `POST /api/v1/auth/refresh/` with `X-CSRFToken`, `Origin: https://localhost:8443` and `Host: localhost:8443` headers;
    4. keep the token. On a 401, refresh once.
  * Each iteration: one of `GET /auth/me/`, `/academics/my/enrolments/` (use the real student paths from the
    URL confs), `/assessment/my/grades/`, `/records/my/transcript/`, `/records/my/progress/`, tagged
    `kind:api`, then `sleep(1 + Math.random() * 2)`. In 10% of iterations, `GET /`, parse the `<script src>`
    and `<link href>` under `/assets/`, fetch them, and record the total in the Trend `page_load_ms`.
  * Thresholds: `'http_req_duration{kind:api}': ['med<300', 'p(95)<1000']`, `http_req_failed: ['rate<0.01']`,
    `page_load_ms: ['med<2000']`, `checks: ['rate>0.99']`.
  * `handleSummary` writes `/out/<date>/summary.json` and `summary.txt`.
* `loadtest/README.md`: the exact command sequence (compose up with the overlay, `seed_loadtest`, `mint`,
  `docker compose ... --profile loadtest run --rm k6 run /scripts/k6/exam-peak.js`), host sizing, and a note
  that `page_load_ms` approximates page load. Record one Lighthouse run of `/login` (Chrome DevTools) as
  `docs/evidence/loadtest/<date>/lighthouse.json`.
* DAST and load-test overlays add `nginx` to `DJANGO_ALLOWED_HOSTS` and `https://nginx:8443` to
  `DJANGO_CSRF_TRUSTED_ORIGINS` only when targets use that name. Prefer sending `Host: localhost:8443` and
  `Origin: https://localhost:8443` as above, which needs no change.

### 5c. OpenAPI and Postman (D40)

* `config/settings/schema.py`: `from .test import *`, then `INSTALLED_APPS += ["drf_spectacular"]`,
  `REST_FRAMEWORK = {**REST_FRAMEWORK, "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema"}`, and:
  ```python
  SPECTACULAR_SETTINGS = {
      "TITLE": "SecureLearn LMS API", "VERSION": "1.0.0", "SERVE_INCLUDE_SCHEMA": False,
      "COMPONENT_SPLIT_REQUEST": True,
      "APPEND_COMPONENTS": {"securitySchemes": {
          "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
          "csrfToken": {"type": "apiKey", "in": "header", "name": "X-CSRFToken"},
          "sessionCookie": {"type": "apiKey", "in": "cookie", "name": "__Host-sl_session"}}},
      "SECURITY": [{"bearerAuth": [], "sessionCookie": []}],
  }
  ```
* Generate: `cd backend && DJANGO_SETTINGS_MODULE=config.settings.schema .venv/Scripts/python manage.py spectacular --file ../docs/api/openapi.yaml --validate`.
  No `@extend_schema` decorators in runtime code. Accept warnings and record the warning count in
  `docs/api/README.md`.
* Generated Postman collection: `npx --yes openapi-to-postmanv2@<pinned> -s docs/api/openapi.yaml -o docs/api/SecureLearn.postman_collection.json -p`.
* Hand-written `docs/api/SecureLearn-security-flows.postman_collection.json` plus
  `docs/api/SecureLearn-local.postman_environment.json` (variables `base_url`, `email`, `password`, `totp`,
  all blank; **no secrets committed**). A collection pre-request script sends `X-CSRFToken: {{csrf}}` and
  `Origin: {{base_url}}` on unsafe methods, and `Authorization: Bearer {{access_token}}` except on
  login/refresh/csrf. Requests with test scripts:
  1. csrf;
  2. login;
  3. login/mfa/totp (stores `access_token`);
  4. me (200);
  5. refresh (stores the new token);
  6. replay the previous refresh cookie (expect 401 `refresh_reuse`), done by saving and restoring the cookie in a script;
  7. another student's transcript `records/transcripts/{other}/` (expect 403/404);
  8. logout (204);
  9. me with the old token (401).
* `backend/apps/core/tests/test_openapi_schema.py`: skipped unless `drf_spectacular` imports. It generates
  the schema in memory under `override_settings` and asserts every `api/v1/` URL pattern appears as a path.

### 5d. README and backups

* `README.md` (repo root, new, at most about 150 lines):
  * what the system is;
  * prerequisites (Docker Desktop, Git Bash, Node 22, Python 3.12+);
  * quick start: `sh deploy/scripts/init-secrets.sh`, `docker compose up -d --build`, the seed command from 5a,
    open `https://localhost:8443`;
  * the account table (e-mails and roles only; the password is whatever `DEMO_PASSWORD` was set to; TOTP
    from the seed output);
  * the test commands (section 0); pointers to `docs/SPEC.md`, `docs/SRS_CONFORMANCE_SPEC.md`, `docs/api/`,
    `loadtest/`, `security-tests/`, `docs/ops/`;
  * a warning that demo tooling refuses non-localhost origins and must never be used on a real deployment.
* GPG (M09-02):
  * `deploy/backup/common.sh`: `encrypt() { gpg --batch --yes --trust-model always --cipher-algo AES256 --digest-algo SHA512 --encrypt --recipient "$GPG_RECIPIENT" "$@"; }`.
  * `restore.sh`: decrypt with `--status-fd 2`, capture stderr, and refuse (exit 1, no restore) unless a
    `[GNUPG:] DECRYPTION_INFO <mdc> 9` line is present (9 = AES256; matches CFB+MDC and AEAD forms).
  * `docs/ops/backup-restore.md`: document the pin and the check.
  * Evidence: one restore drill log in `docs/evidence/<date>-backup-aes256.md` showing the DECRYPTION_INFO line.

### Acceptance criteria (WP5)

* Backend tests (5a, 5c) green.
* `docs/api/openapi.yaml` exists and validates; both Postman collections import into Postman and the security
  flow runs green against the local stack.
* The k6 run completes against 500 VUs, with the summary saved under `docs/evidence/loadtest/<date>/`.
  Thresholds are reported honestly: if the host cannot meet `med<300`, record the numbers and the host spec.
  Do not loosen the thresholds.
* README quick start followed from a clean clone works (the implementer runs it).
* The restore drill shows AES256.

---------------------------------------------------------------------------------------------------

## WP6: DAST scripts and evidence

**SRS / RTM:** DAST-01 (SQLi, ZAP), DAST-02 (IDOR replay), DAST-03 (cookie audit, CSRF), DAST-04 (JWT
forgery and replay), FUNC-01 (brute force). Rubric criterion 4 (session/cookie hijacking and IDOR replay
tests with before/after logs).

**Frozen-file approvals:** none (new top-level directory). `docker-compose.yml` and `deploy/compose/dast.yml` (new).

### Layout

```
security-tests/
  README.md                 # how to run, prerequisites, what each test proves
  requirements.txt          # pinned: pytest, requests, pyotp, PyJWT, cryptography
  conftest.py               # fixtures: base_url, sessions per role, evidence writer, redaction
  lib/client.py             # Session wrapper: CSRF bootstrap, Origin header, bearer, login(+TOTP), pacing
  lib/evidence.py           # JSONL transcript writer with redaction
  test_dast02_idor.py
  test_dast03_cookies_csrf.py
  test_dast04_jwt.py
  test_session_fixation.py
  test_session_replay_logout.py
  test_device_binding.py
  test_func01_bruteforce.py   # runs last (pytest -p no:randomly; file order)
  zap/af-plan.yaml
  zap/get_auth.py
  run_dast.sh                # orchestrates everything, writes docs/evidence/dast/<YYYY-MM-DD>/
deploy/compose/dast.yml      # backend/worker: DJANGO_SETTINGS_MODULE=config.settings.demo; DEMO_JWT_ACCESS_TTL_SECONDS from env
```

### Configuration (environment variables, documented in `security-tests/README.md`)

| Variable | Meaning |
|---|---|
| `SL_BASE_URL` | Default `https://localhost:8443`. |
| `SL_VERIFY_TLS` | Default `false` for the local self-signed certificate; any other target requires `true`. |
| `SL_PASSWORD` | The `DEMO_PASSWORD` used by the seed. |
| `SL_TOTP_SEED` | The `DEMO_TOTP_SEED`; TOTP secrets are recomputed with the same derivation as 5a. |

Accounts come from the seed: `student`, `student_other`, `student_third`, `instructor_cs`, `instructor_math`,
`hod_cs`, `dast_lockout` at `@demo.securelearn.invalid`.

### Client rules (`lib/client.py`)

* One `requests.Session` per simulated browser. Every request sends `User-Agent: SecureLearn-DAST/1.0`.
  Unsafe methods send `Origin: <SL_BASE_URL>` and `X-CSRFToken`.
* `login(email, totp=None)`: GET csrf, POST login, POST mfa/totp when required. Keep `access_token`.
* Login pacing: at most 8 logins per minute per process (nginx `auth` zone is 10 per minute). Sleep as needed.
  Reuse logged-in sessions across tests (session-scoped fixtures).
* Redaction: the evidence writer replaces every token, cookie value, password, TOTP code and secret with
  `sha256(value)[:12]` before writing.

### Tests (black-box against the running stack; each test writes request/response pairs to the transcript)

* **DAST-02 IDOR replay** (`test_dast02_idor.py`):
  1. As `student`: upload a small PDF (WP2) to an enrolled assignment; read own grades, transcript and file id.
  2. Replay with `student_other`: GET the file receipt and download, `records/transcripts/<student id>/`, and
     PATCH the grade id. Expect 404 or 403, never 200, and never A's data in the body.
  3. Same with `instructor_math` (other department) on file, gradebook and submissions: 404.
  4. `hod_cs` on the file: 200 when CLEAN (positive control).
* **DAST-03 cookies and CSRF** (`test_dast03_cookies_csrf.py`):
  1. Parse raw `Set-Cookie` from login, refresh and csrf. For the session, refresh and csrf cookies assert:
     name starts with `__Host-`; `Secure`; `HttpOnly`; `SameSite=Strict`; `Path=/`; no `Domain`.
     Write `cookie-audit.json`.
  2. Headers on `/` and on an API response: CSP contains `default-src 'self'`, `object-src 'none'`,
     `frame-ancestors 'none'`; HSTS `max-age>=31536000`; `X-Frame-Options: DENY`; `Referrer-Policy: no-referrer`;
     `X-Content-Type-Options: nosniff`.
  3. CSRF, with a valid session and bearer: POST `auth/sessions/revoke-others/` without `X-CSRFToken` gives
     403 `csrf_failed`; with the token but `Origin: https://evil.example` gives 403; with the correct Origin
     and token gives 200.
* **DAST-04 JWT** (`test_dast04_jwt.py`), each against `/auth/me/` with the victim's cookies: an `alg:none`
  token; HS256 signed with the public JWK bytes (key confusion); RS256 with a fresh key; the real token with
  `sub` edited (signature broken); the real token with an extra header `jku`. Each must give 401.
  Refresh replay: refresh once, replay the old refresh cookie, expect 401 `refresh_reuse`; then the new
  refresh and the current access token are also rejected (401).
* **Session fixation** (`test_session_fixation.py`):
  1. Plant `__Host-sl_session=<attacker value>` before login, then log in: the cookie value after login
     differs, and the planted value presented alone gives 401.
  2. For a TOTP user, record the session cookie after the password step (S1) and after the MFA step (S2):
     S1 differs from S2, and S1 replayed gives 401.
* **Cookie replay after logout** (`test_session_replay_logout.py`): capture the cookies and bearer, log out,
  replay `/auth/me/` (401) and `/auth/refresh/` with the old refresh cookie (401).
* **Device binding** (`test_device_binding.py`): copy the cookies and bearer into a second client with
  `User-Agent: Mozilla/5.0 ... Firefox/...`. Expect 401 `session_drift`, after which the original client
  also gets 401.
* **FUNC-01 brute force** (`test_func01_bruteforce.py`):
  1. 5 wrong passwords for `dast_lockout`: the responses show backoff (429 with `Retry-After` as defined in
     WP1) or `invalid_credentials`.
  2. The correct password is then refused within the window (429 or 400), and an unknown e-mail behaves the same.
  3. Document that the account unlocks after 15 min (or via `manage.py recover_account`).

### ZAP authenticated active scan (DAST-01 and general)

* `docker compose -f docker-compose.yml -f deploy/compose/dast.yml up -d` with `DEMO_JWT_ACCESS_TTL_SECONDS=3600`
  (D41; written into the evidence summary).
* `zap/get_auth.py` runs in a `python:3.12-slim` container on network `securelearn_edge`. Target
  `https://nginx:8443`, headers `Host: localhost:8443`, `Origin: https://localhost:8443`, UA `SecureLearn-DAST/1.0`.
  It logs in as `instructor_cs` (TOTP) and writes `out/auth.env` with `ZAP_AUTH_HEADER`, `ZAP_COOKIE`,
  `ZAP_CSRF`. Both containers sit in the edge /24, so device binding holds.
* `zap/af-plan.yaml` (ZAP Automation Framework), run with `ghcr.io/zaproxy/zaproxy:<pinned stable tag>`
  on the same network:
  * context include `https://nginx:8443/api/v1/.*`;
  * **exclude**: `/api/v1/auth/logout/`, `/api/v1/auth/refresh/` (rotation would trip reuse detection and
    end the scan), `/api/v1/auth/sessions/.*`, `/api/v1/auth/password/.*`, `/api/v1/auth/mfa/.*`;
  * `replacer` rules setting `Authorization`, `Cookie`, `X-CSRFToken`, `Origin: https://localhost:8443`,
    `Host: localhost:8443` and `User-Agent: SecureLearn-DAST/1.0` on every request;
  * an `openapi` job importing `/zap/wrk/openapi.yaml` (copy of `docs/api/openapi.yaml`) with target URL override;
  * `activeScan` with the default policy (`maxScanDurationInMins: 60`);
  * `report` jobs: `traditional-html` and `traditional-json` into `/zap/wrk/out`.
* `run_dast.sh`:
  1. checks that the stack is healthy and the env variables are set;
  2. runs `pytest -q --junitxml=$OUT/pytest-junit.xml | tee $OUT/pytest-report.txt` (default TTL stack);
  3. restarts the backend with the DAST overlay; runs `get_auth.py` and ZAP;
  4. copies reports to `$OUT/zap/`;
  5. restores the default stack;
  6. writes `$OUT/SUMMARY.md` (date, git commit, stack settings including D41, pass/fail per test id,
     ZAP alert counts by risk).
  `OUT=docs/evidence/dast/$(date -u +%F)`.
* Evidence must never contain raw secrets. The implementer greps `$OUT` for the access token, refresh cookie and
  password values used in the run, and the grep must find nothing.

### Acceptance criteria (WP6)

* `run_dast.sh` completes against the local stack, and `docs/evidence/dast/<date>/` holds the junit XML,
  pytest report, `http-transcript.jsonl`, `cookie-audit.json`, the ZAP HTML/JSON and `SUMMARY.md`.
* Every pytest passes. Any High ZAP alert is either fixed (through the normal implementation, test and design review
  flow) or written up as a false positive with the reason in `SUMMARY.md`.
* The secret grep is clean.

---------------------------------------------------------------------------------------------------

## 3. Documentation that becomes stale (update after the relevant WP lands)

| File | Statement | Becomes stale after |
|---|---|---|
| `docs/SPEC.md` section 0 | "Session registry, 30 min idle / 12 h absolute timeouts" | WP1 |
| `docs/SPEC.md` D3 | `refresh_token_hash` = SHA-256 of the session key; "refresh token rotation maps to session-key rotation" | WP3 (superseded by D32) |
| `docs/SPEC.md` section 3 | middleware list: "413 above 1 MB", "older than 12 h"; no query-allowlist middleware; request path "1 MB cap"; networks (no `scan`, no clamav, no uploads volume) | WP1, WP2 |
| `docs/SPEC.md` section 4 | "30 min idle, 12 h absolute"; "JSON-only API, 1 MB cap"; cookie row lacks the refresh cookie; no JWT, ClamAV, ETag or signed-transcript rows; Referrer-Policy value unspecified | WP1 to WP4 |
| `docs/SPEC.md` 6.1 / 6.2 | R-SERIALIZER lacks the strict mixin; R-THROTTLE lacks `refresh`/`upload`/`verify`; "JSON only (requests)"; error-code list and status codes (412, 428) | WP1 to WP4 |
| `docs/SPEC.md` section 7 | `sessions` columns; table count "33"; no `refresh_tokens`, `submission_files`, `mfa_recovery_codes`, `issued_transcripts`, `grades.version` | WP2 to WP4 |
| `docs/SPEC.md` 8.1 / 8.5 / 8.6 / 8.8 | login response shape, no refresh or recovery endpoints; "Typed ... no uploads"; PATCH grade without If-Match; transcript "JSON; printing via a print stylesheet (no files stored)"; no dashboard | WP2 to WP4 |
| `docs/SPEC.md` 9.1 | "Cookie session, CSRF token in memory" (now also an in-memory bearer) | WP3 |
| `docs/SPEC.md` 12 | `seed_demo` usage (DEBUG-only), no demo settings | WP5 |
| `docs/SPEC.md` 13 | gaps list (add the new residual risks below) | all |
| `backend/apps/accounts/middleware.py`, `models.py` (UserSession docstring) | "12-hour", "30 min", `refresh_token_hash` meaning | WP1, WP3 |
| `backend/apps/assessment/models.py` (Submission docstring) | "Typed online answer (no uploads)" | WP2 |
| `backend/apps/records/models.py` | "No models" | WP4 |
| `backend/config/settings/base.py` comments | "30 idle minutes", "no uploads exist" | WP1, WP2 |
| `backend/apps/core/authentication.py` docstring | cookie-session-only authentication | WP3 |
| `frontend/src/lib/api.ts`, `frontend/src/auth/AuthContext.tsx` headers | "The browser never holds a token" | WP3 |
| `frontend/eslint.config.js` NO_STORAGE message | "the session lives in an HttpOnly cookie" (add: access token in memory) | WP3 |
| `deploy/nginx/nginx.conf` | "client_max_body_size 1m; matches Django's 1 MB cap" | WP2 |
| `docker-compose.yml` header | network list and egress purposes (ClamAV) | WP2 |
| `docs/REPORT.md` l.17, 29, 31 | "1 MB cap"; Argon2id without parameters; "no token is ever handed to browser script" | WP1 to WP3 |
| `docs/milestone1-design.txt` l.222, 303, 310, 311 | "no uploads"; "30 idle minutes ... 12 hours"; "capped at 1 MB"; "no file uploads, no malware-upload risk" | Historical milestone document: do **not** edit; record the deviations in SPEC.md D-list instead |
| Security Evaluation Report (`docs/SecureLearn_Security_Evaluation_Report.docx/.pdf`) | 1 MB cap (table "nginx"); "design avoids file uploads altogether" and GDPR Art. 5(1)(c) row "No file uploads"; Avoid treatment "no file uploads"; "30 minutes idle, 12 hours absolute" (two places); Referrer-Policy `strict-origin-when-cross-origin` (two excerpts); "no authenticated active scan ... no load test"; throttling paragraph (no backoff, refresh or upload scopes); RTM M06-03/04 previously session-based | WP1 to WP6 |
| Risk register (`docs/SecureLearn_Risk_Register.xlsx`) | R12 "no file uploads" as a storage control; R16 "JSON only, 1 MB"; R06 "exam load test within 90 days"; missing risks: malicious upload, JWT signing-key compromise, refresh-token theft | WP2, WP3, WP5 |
| `docs/ops/deploy.md`, `vault.md`, `key-rotation.md`, `backup-restore.md`, `logging-siem.md`, `hardening.md` | new secrets (`jwt_signing_key`, `transcript_signing_key`) and their rotation; ModSecurity body limits; clamav egress; new SIEM events (`token.refresh_reuse`, `session.drift`, `upload.malware`); GPG AES256 pin and backup events | WP2 to WP5 |

---------------------------------------------------------------------------------------------------

## 4. Residual risks to carry into SPEC.md section 13 and the report

1. **XSS can still use the in-memory access token** while the page is open (the SRS-accepted trade-off).
   CSP, DOMPurify and the ESLint bans remain the controls.
2. **Device binding false positives** (mobile networks, VPNs, Private Relay) force re-login (D33).
   SECRET_KEY rotation logs everyone out.
3. **Per-IP limits and campus NAT.** The login IP threshold of 5 per 15 min (SRS), the nginx auth zone and
   the existing anonymous DRF throttle (30/min per IP, which also covers `GET /csrf/` at every SPA boot) can
   lock out a shared NAT address. `LOGIN_IP_FAILURE_THRESHOLD` is configurable; CAPTCHA remains. This
   predates the milestone; keep it in the risk register.
4. **Redis is not persistent.** A restart loses the jti deny-list and backoff counters. Tokens of revoked
   sessions are still refused by the registry check; only defence in depth is lost.
5. **A lost refresh response** (network drop after server rotation) looks like reuse and logs the user out.
   This fails safe.
6. **ClamAV**: signature-based only. A file CLEAN today is not rescanned when signatures update. The PDF
   active-content check decodes name escapes and inflates Flate object streams only; streams under other or chained
   filters (ASCII85, LZW) are left to clamd.
10. **Coursework scan verdict and one DB role** (WP2): web and worker share `lms_app`, so the owner's session can set
   `scan_status = 'CLEAN'`. That alone never serves a file: CLEAN also requires the worker to have moved the file into
   `clean/`, and a CLEAN row without it answers 409 with audit DENIED and the security event `upload.clean_without_file`.
   Remaining: code execution in the backend or worker container (same uid, same volume) could move files itself. Full
   fix: a separate worker DB role with UPDATE on the scan columns only, and an upload volume the web tier mounts
   without write access to `clean/`.
7. **15-minute idle during quizzes**: a student reading without typing for 15 minutes is signed out.
   Answers already saved remain and the attempt resumes. Optional UX: warn at 13 minutes.
8. **D41**: the ZAP scan ran with a 1 h access TTL (test environment only).
9. **Not implemented**: M06-07 DPoP, M07-05 crypto-shredding, OIDC.

---------------------------------------------------------------------------------------------------

## WP7 — remaining SRS gaps

**Targets (RTM `docs/RTM.md` rows):** M07-01, M08-03, constraint 5.1 (WP7a); M07-02 and the Bandit gap in RTM
section 5 item 5 (WP7b); M09-01, M09-02 (WP7c); decision records for these and for the P3 items that stay out
(M06-07, M07-05). Deadline 13 December 2026. Written 5 December 2026.

### 7.0 Facts found while writing this WP (they change what the RTM claims)

1. **Bandit has no High-severity finding.** `docs/evidence/scans/2026-11-19/bandit.txt` says "No issues identified";
   its "High: 1" is under *"Total issues (by confidence)"*. `bandit.json` `_totals`: `SEVERITY.HIGH 0`,
   `SEVERITY.LOW 1`, `CONFIDENCE.HIGH 1`. The CI gate (`-ll`) filtered that one Low issue. A re-run on 5 December 2026
   (bandit 1.9.4, CI scope `backend/apps backend/config -x '*/tests/*,*/migrations/*'`, no `-ll`) gives
   0 High, 0 Medium and 3 Low: B101 `apps/rbac/catalogue.py:197` (assert, High confidence: this is the "High"),
   B105 `apps/accounts/models.py:152` (`RevokeReason.PASSWORD` enum label), B105 `apps/accounts/services/sessions.py:106`
   (`"token_type": "Bearer"`). With `-ll` the exit code is 0. The RTM M05-01 residual and section 5 item 5 must be corrected (7b.6).
2. **Redis runs as root today.** `docker exec securelearn-redis-1 grep Uid /proc/1/status` gives `0`. The image entrypoint
   drops to `redis` only when `$1 = redis-server`, and our `command: ["sh", "-c", ...]` makes `$1 = sh`. WP7a fixes it.
3. **Grades have no Postgres RLS.** RLS exists on `submissions`, `quiz_attempts`, `messages` and `submission_files` only.
   pgAudit object auditing does cover `grades` and `grade_history`. D43 claims only the controls that exist.
4. **There is no grade "feedback" column and no disciplinary-notes table.** The free text about a grade is
   `grade_change_requests.reason` (appeal or correction reason; may hold medical or personal circumstances),
   `grade_change_requests.decision_note`, and `grade_history.reason` (it copies `"<request reason> / <decision note>"`,
   `services/grading.py:287`). `grade_history` is **insert-only** (trigger plus revoked UPDATE for `lms_app`), and that
   affects key rotation (7b.3).
5. **Sessions live in Redis** (`SESSION_ENGINE = cache`, `base.py:151`), and Redis has no persistence. Any Redis
   container restart signs every user out and drops the jti deny-list and the limiter counters. WP7a needs exactly one
   Redis restart and plans for it.
6. The live project was started with `docker-compose.yml`, `deploy/compose/prod.yml` and `deploy/compose/mailcatcher.yml`
   (container label `com.docker.compose.project.config_files`), profiles `waf` and `edge`. Docker 29.9.2, Compose v5.6.1.
   Live Redis is 7.4.12 and live `DB_SSLMODE` is `verify-full`.
7. **MinIO no longer publishes community images.** Upstream stopped shipping binaries and images in late 2025 and the
   project is in maintenance mode. `quay.io/minio/minio` is frozen at the September 2025 release, before the
   CVE-2025-62506 fix. WP7c therefore uses Chainguard's free rebuilds, pinned by digest (7c.1).

### 7.1 Decisions D42 to D45 (copy into SPEC.md section 1 and into the section 1 table above when each WP lands)

| # | Decision | Why |
|---|---|---|
| D42 | **Internal transport: TLS on every internal hop where we control both ends (TLS 1.3 enforced for gunicorn and Redis, verify-full for Postgres), plus mTLS on the gateway-to-API hop.** A new private **SecureLearn Internal Service CA** (ECDSA P-384, 5 years, `pathlen:0`) lives in `secrets/tls/internal/`. It is separate from the Postgres CA, which stays unchanged. Leaf certificates are ECDSA P-256, valid 397 days. (a) **nginx to gunicorn: mTLS, TLS 1.3 only.** gunicorn uses `cert_reqs = CERT_REQUIRED` with the internal CA, and nginx verifies the name `backend` (`proxy_ssl_verify on`). Only two certificates carry `clientAuth`: `nginx-client` (clientAuth only) and `backend` (serverAuth plus clientAuth, needed only for its own healthcheck call over loopback). The redis and minio certificates are serverAuth only, and OpenSSL refuses them as client certificates (EKU purpose check). (b) **backend, worker and migrate to Redis: TLS 1.3**, verified against the CA and the hostname, with `requirepass` kept. The plaintext port is off (`--port 0`), and Redis runs as uid 999 instead of root. (c) **Postgres: unchanged** (`verify-full`, SCRAM, its own CA; the server accepts TLS 1.2 or later and the current client library negotiates TLS 1.3, which `check-internal-tls.sh` T10 confirms). `prod.py` now refuses any other `DB_SSLMODE`. (d) Existing verified hops stay as they are: Cloudflare edge to cloudflared (outbound tunnel, authenticated by the tunnel credential), cloudflared to WAF (Origin CA cert verified by the tunnel), WAF to nginx (`PROXY_SSL_VERIFY on` against the Origin CA root, `prod.yml`). (e) The backup host's `mc` to MinIO (WP7c) uses TLS with the internal CA plus an access key. **Deviations (documented, not fixed):** worker to clamd stays plain TCP because clamd has no TLS. It runs on the `internal` `scan` network, whose only members are the worker and clamd. backend/worker to Mailpit is plain SMTP, from the temporary local mail catcher overlay (R19, `mailcatcher.yml`). Production mail uses `EMAIL_USE_TLS=true`, and the overlay must be removed before real mail is sent. Loki, Promtail and Vault Agent are not deployed (D14). | M07-01 asks for TLS on internal service-to-service links. M08-03 and constraint 5.1 ask that the internet-facing tier reaches the PII tier only through mTLS and validated JWTs. Here the only "cloud frontend" is Cloudflare's edge, which reaches the origin only through the outbound tunnel. Inside the origin, the gateway tier (WAF plus nginx, the only internet-reachable containers) holds no DB credential, has no route to `data`, and reaches the API only over mTLS. The API still validates the JWT and session (D32). IPsec was rejected because there is no second site. Client certificates for Redis were rejected: the password plus server-authenticated TLS already gives confidentiality, integrity and server identity, and three more client certificates would add rotation work but no new property on an `internal` network. Costs: TLS handshake CPU (kept low by one cached `SSLContext` per gunicorn worker, upstream keepalive and session reuse); one Redis restart at cutover signs everyone out once; certificates expire after 397 days (`gen-internal-certs.sh --check` goes into the monthly ops check). **Status after WP7a:** M07-01 Met with deviation (clamd, Mailpit); M08-03 Met with deviation (Cloudflare Tunnel instead of IPsec or mTLS at the edge, with mTLS from gateway to API); 5.1 Met. |
| D43 | **M07-02 scope: free text about a student's grade is column-encrypted; numeric scores stay plaintext.** These become `EncryptedTextField` (AES-256-GCM, AAD `table.column\|pk`, keys from the Docker secret or Vault, existing rotation): `grade_change_requests.reason` -> `reason_enc`, `grade_change_requests.decision_note` -> `decision_note_enc`, `grade_history.reason` -> `reason_enc`. Already encrypted: national ID, phone, date of birth, address, TOTP secrets, quiz answer keys. No disciplinary-notes entity exists. New rule **R-ENCRYPT-FREETEXT** for SPEC 6.1: any future free-text field about a student's conduct, health, circumstances or a grade decision must be an `EncryptedTextField`. **Numeric scores stay plaintext `NUMERIC`** (`grades.score`, `grades.rubric_scores`, `grade_history.old_score/new_score`, `quiz_attempts.score`, `submissions.similarity_score`), together with `grade_change_requests.proposed_score`. **Compensating controls actually in place:** scoped RBAC enforced server-side on every grade query (R-SCOPE; students see only their own PUBLISHED grades); pgAudit object auditing on `grades` and `grade_history`, with `grade_change_requests` added by WP7b (all DML and SELECT, `log_parameter=off`); insert-only `grade_history` (trigger, and `lms_app` lacks UPDATE/DELETE); a separation-of-duties CHECK (approver is not the grader); `If-Match` versioning (D35); the hash-chained app audit log; TLS on every DB hop (D42); LUKS at rest and AES-256 GPG backups. **RLS is not claimed:** `grades` has no RLS policy (7.0 item 3). | Scores are aggregated in SQL (transcripts, CSV exports, dashboards, averages), checked by DB constraints (`score >= 0`, versioning) and sorted. Encrypting them would move every aggregate into Python, drop the DB-level integrity checks, and still not stop an attacker holding the app's keys (an app-tier compromise has both the ciphertext and the keys). The column-encryption threat is DB-file or backup theft, which LUKS and GPG already cover, and SQL injection exfiltration, which ORM-only access plus the Semgrep and Bandit gates cover. Free text is different: it can hold special-category data (health, family circumstances in appeals), is never aggregated, and is cheap to encrypt. Adding RLS to `grades` would touch about 70 query sites, including Celery jobs that run without a user GUC, which is not safe on a live system before 13 December. It is recorded as residual risk 13. **Backups:** the migration rewrites both tables (`CLUSTER`) so the dropped plaintext columns are physically gone from the live database, but WAL archives and base backups taken before the rewrite still hold the plaintext; they age out with the 35-day backup retention (key-rotation and backup-restore procedures unchanged). **Status after WP7b:** M07-02 Met with deviation (numeric scores plaintext, compensating controls above). |
| D44 | **Tiered storage (M09-01) and WORM backups (M09-02) through an on-prem MinIO object tier.** **Hot:** PostgreSQL `pgdata` and the `uploads` volume on the local array (live PII, grades, coursework; on-prem per M07-03). **Warm:** MinIO, S3-compatible, Chainguard image pinned by digest, single node. It runs only on a new `internal` `storage` network: no published port, console off, TLS with the internal CA. Bucket `securelearn-backups` is created `--with-lock` (versioning on) with a default retention of **Object Lock COMPLIANCE 30 days**, lifecycle expiry after 35 days (noncurrent versions after 1 more day) and a hard bucket quota. It receives each nightly GPG dump, globals file and uploads tar, and each weekly base backup, with their `.sha256` and `.sig`. **Cold:** the rotated offline drive (weekly, locked room) and the off-site rsync copy (existing). **Cloud/static:** lecture video is embedded from YouTube or Vimeo (cloud-hosted, allow-listed), and SPA assets are served `immutable` and cached at Cloudflare's edge. **Credentials:** Docker secrets. The MinIO root credential is mounted only into `minio` and the one-shot `minio-init`. The backup scripts use a least-privilege `securelearn-backup-writer` user: PutObject, GetObject and ListBucket on that bucket only, with no delete, no retention or legal-hold change, and no admin. | M09-02 asks for WORM. In COMPLIANCE mode no credential, root included, can shorten the retention or delete a locked version before it expires, so a stolen app credential, backup credential or MinIO root credential cannot destroy recent backups. **Deviations:** (1) The object tier is private on-prem object storage, not public cloud. M07-03 forbids PII in the cloud, and every backup and every coursework file contains PII. "Static lecture PDFs" have no feature in this system, and lecture video is already offloaded to the cloud. (2) WORM is enforced by the MinIO API. On the same host, an attacker with host root can delete the volume or change the clock, so the offline drive stays the last line against ransomware. Production recommendation: run MinIO on a separate storage node with separate admin credentials (the compose service moves unchanged). (3) WAL segments are not copied to the warm tier, so the immutable copy has RPO 24 h (nightly). Point-in-time recovery (RPO 5 min) still uses the local, offline and off-site copies. **Status after WP7c:** M09-01 Met with deviation (1); M09-02 Met with deviation (2). |
| D45 | **P3 items kept out, with reasons: M06-07 DPoP and M07-05 per-user crypto-erasure.** **DPoP** would need a non-extractable WebCrypto key pair in the SPA, a proof on every request (uploads included), server-side proof validation (`htm`, `htu`, `iat`, a `jti` replay cache, nonces) and changes to `frontend/src/lib/api.ts` (frozen), the DRF auth class and refresh. That is high regression risk on a live system in 8 days. What already covers it: an access JWT is valid only together with the HttpOnly `__Host-` session cookie and its registry row (D32); device-binding invalidation on drift (D33); TTL of 15 minutes or less; refresh rotation with reuse detection; the jti deny-list. **Crypto-erasure** would need per-student DEKs wrapped by a KEK, re-encryption of every student-linked row, and a backup format encrypted per student. That conflicts with whole-database `pg_dump` and with the new immutable tier. What covers it instead: erasure anonymises the live row (statutory records kept, M07-04); backups are encrypted to an offline private key and expire after 35 days (WORM lock 30 days), so they are "beyond use" in the ICO's sense; and **a restore replays erasures**. Before reopening after any restore, the operator re-applies every `user.erase` and `privacy.retention.anonymise` event dated after the backup timestamp (source: security log or SIEM export, or the damaged database if it is readable). This step is added to `docs/ops/backup-restore.md` in WP7c. | Both are P3. Their residual risks are bounded by existing controls and stated in the RTM: token replay needs both the in-memory token and the cookie from the same network and UA context, realistically through XSS (CSP, DOMPurify, ESLint bans); erased data survives in encrypted backups for at most 35 days. **Status:** M06-07 and M07-05 stay Not implemented (P3, justified). |

### 7.2 Order, schedule and live-site rules

| Order | WP | Depends on | Dates | Why |
|---|---|---|---|---|
| 1 | WP7b feedback encryption + Bandit | none | build 6-8 Dec, live 8 Dec | Code plus one migration. No infrastructure change, no session loss. Disjoint files from WP7a, so it can run in parallel. |
| 1 | WP7a mTLS + Redis TLS | none | build 6-8 Dec, rehearsal 8 Dec, live 9 Dec (quiet hour) | One short window; signs every user out once. |
| 2 | WP7c MinIO tier | WP7a (internal CA, minio leaf, `init-secrets.sh` and compose edits) | build 10 Dec, live 11 Dec, first nightly and restore-from-warm drill 11-12 Dec | Adds services only; the running services are not changed. |
| 3 | Docs, RTM, report | all | 12 Dec | 7.3 and 7.5. |

**Live-site rules (every WP):**
* **L1 Rehearse first** on the separate `securelearn-loadtest` project (`./secrets-loadtest`, port 9443). Agree it with the project lead
  first: someone else may be using that project for M09-03 or WP6, and a Redis restart there wipes the minted
  load-test sessions. Never rehearse on the live project.
* **L2 Rollback ready before touching live.** `docker tag securelearn-backend:local securelearn-backend:pre-wp7x` (the same
  for `securelearn-nginx:local`), keep the previous versions of every changed file (git commit on
  `milestone3-srs-conformance` before the change), and copy `./secrets` to the offline drive after new secrets are generated.
* **L3 Live commands always name the live files:**
  `LIVE="-f docker-compose.yml -f deploy/compose/prod.yml -f deploy/compose/mailcatcher.yml --profile waf --profile edge"`
  (WP7c adds `--profile storage`). Re-check the container label before starting. Never `down`, never `-v`, never `up`
  without `--no-deps` during a window.
* **L4 Smoke test after every live step:** `GET https://<public host>/api/v1/health/` returns 200 through Cloudflare; a demo
  student signs in and opens grades; a demo instructor signs in with TOTP; for WP7a also a coursework upload that reaches CLEAN
  (proves worker to Redis broker to clamd).
* **L5 Load test:** if M09-03 has not run yet when WP7a lands, run it after WP7a (TLS adds per-request cost). If it ran before,
  re-run the 5-minute hold at 500 VUs after WP7a and record both.

---------------------------------------------------------------------------------------------------

### WP7a: mTLS nginx to gunicorn, TLS to Redis, Postgres verify-full enforced

**SRS:** M07-01, M08-03, constraint 5.1. **Decision:** D42.

**Frozen-file approvals:** `backend/config/settings/{base,prod}.py`, `backend/apps/core/tests/test_prod_settings.py`,
`backend/apps/core/tests/test_demo_tools.py` (env only, if needed), new `backend/apps/core/tests/test_internal_tls.py`.
(Not frozen, listed for clarity: `backend/gunicorn.conf.py`, `backend/Dockerfile`, new `backend/healthcheck.py`,
`deploy/**`, `docker-compose.yml`, `.env.example`.) **No new dependency.**

#### 7a.1 Certificates: `deploy/scripts/gen-internal-certs.sh [DIR] [--renew NAME | --check]` (new)

Same structure and guards as `gen-pg-certs.sh`: `MSYS_NO_PATHCONV=1`, cd to the repo root, `DIR` is a plain name
(default `secrets`), idempotent (creates only missing files), `umask 077`, no `.csr`/`.ext`/`.srl` left behind.
Output directory `DIR/tls/internal/` (mode 700).

* CA, if missing: `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -days 1825 -nodes
  -keyout ca.key -out ca.crt -subj "/CN=SecureLearn Internal Service CA"
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"`.
* Leaves (each created only if its `.key` or `.crt` is missing): `openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes`,
  signed with `-sha256 -days 397 -set_serial 0x$(openssl rand -hex 16)`, extensions
  `basicConstraints=critical,CA:FALSE`, `keyUsage=critical,digitalSignature`, plus:

  | File stem | CN | subjectAltName | extendedKeyUsage |
  |---|---|---|---|
  | `backend` | backend | `DNS:backend,DNS:localhost,IP:127.0.0.1` | `serverAuth,clientAuth` |
  | `nginx-client` | nginx | `DNS:nginx` | `clientAuth` |
  | `redis` | redis | `DNS:redis,DNS:localhost,IP:127.0.0.1` | `serverAuth` |
  | `minio` | minio | `DNS:minio,DNS:localhost,IP:127.0.0.1` | `serverAuth` (used by WP7c) |

* Permissions: `chmod 644` on every `.crt` and leaf `.key` (Compose bind-mounts file secrets with host permissions; the
  containers run as uids 10001, 101, 999 and 65532; the directory stays 700, the same accepted pattern as `gen-pg-certs.sh`),
  and `chmod 600 ca.key`.
* `--renew NAME`: delete and reissue that one leaf (CA unchanged). `--check`: print `notAfter` for every certificate and
  exit 1 if any leaf expires within 30 days or fails `openssl verify -CAfile ca.crt`.
* `deploy/scripts/init-secrets.sh`: after the `gen-pg-certs.sh` line add `sh deploy/scripts/gen-internal-certs.sh "$S"`.
* Run it for **both** directories: `sh deploy/scripts/init-secrets.sh` and `sh deploy/scripts/init-secrets.sh secrets-loadtest`
  (existing files are kept; only the new ones are created).

#### 7a.2 gunicorn (`backend/gunicorn.conf.py`)

Append:
```python
import ssl

_tls_cert = os.environ.get("GUNICORN_TLS_CERT", "")
if _tls_cert:
    # Internal mTLS (D42): nginx must present a client certificate issued by the internal service CA.
    for _p in (_tls_cert, os.environ["GUNICORN_TLS_KEY"], os.environ["GUNICORN_TLS_CA"]):
        if not os.path.isfile(_p):
            raise RuntimeError(f"gunicorn TLS file missing: {_p}")
    certfile = _tls_cert
    keyfile = os.environ["GUNICORN_TLS_KEY"]
    ca_certs = os.environ["GUNICORN_TLS_CA"]
    cert_reqs = ssl.CERT_REQUIRED

    _ssl_ctx = None  # gunicorn calls the hook for every connection: build the context once per worker process

    def ssl_context(conf, default_ssl_context_factory):
        global _ssl_ctx
        if _ssl_ctx is None:
            ctx = default_ssl_context_factory()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            _ssl_ctx = ctx
        return _ssl_ctx
elif os.environ.get("GUNICORN_ALLOW_PLAINTEXT", "").lower() != "true":
    raise RuntimeError("GUNICORN_TLS_CERT is required (internal mTLS, D42); "
                       "GUNICORN_ALLOW_PLAINTEXT=true is for local debugging only")
```
`gunicorn.conf.py` also sets `control_socket_disable = True` (no `gunicornc` control socket). (Installed gunicorn 27.0.1: `sock.ssl_context()` builds `create_default_context(Purpose.CLIENT_AUTH, cafile=ca_certs)` and
sets `verify_mode = cert_reqs`, then calls this hook.) Nothing in compose sets `GUNICORN_ALLOW_PLAINTEXT`.

#### 7a.3 Backend healthcheck (`backend/healthcheck.py` new, `backend/Dockerfile`)

`healthcheck.py`: when `GUNICORN_TLS_CERT` is set, open `http.client.HTTPSConnection("127.0.0.1", 8000, timeout=3)` with
`ssl.create_default_context(cafile=$GUNICORN_TLS_CA)`, `minimum_version = TLSv1_3`, and
`load_cert_chain($GUNICORN_TLS_CERT, $GUNICORN_TLS_KEY)` (the backend leaf has `clientAuth`, and the hostname check
passes on `IP:127.0.0.1`). Otherwise use plain `HTTPConnection("127.0.0.1", 8000)`. `GET /api/v1/health/`; exit 0 only
on status 200, and exit 1 on any exception. The Host header stays `127.0.0.1:8000`, as today. Dockerfile:
`HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=60s --start-interval=2s CMD ["python", "/app/healthcheck.py"]`
(start-interval brings the healthy state forward to about 2 to 5 s after gunicorn is up, which shortens the cutover gap).

#### 7a.4 nginx (`deploy/nginx/proxy-api.conf`, `deploy/nginx/Dockerfile`)

`proxy-api.conf`: replace `proxy_pass http://django;` with
```nginx
proxy_pass https://django;
proxy_ssl_certificate /run/secrets/nginx_client_cert;
proxy_ssl_certificate_key /run/secrets/nginx_client_key;
proxy_ssl_trusted_certificate /run/secrets/internal_ca_cert;
proxy_ssl_verify on;
proxy_ssl_verify_depth 1;          # leaf directly under the internal CA (pathlen:0)
proxy_ssl_name backend;            # must match the backend certificate SAN
proxy_ssl_server_name on;
proxy_ssl_protocols TLSv1.3;
proxy_ssl_session_reuse on;
```
Keep the `upstream django { server backend:8000; keepalive 16; }` block. Dockerfile: add `curl` to the existing
`apk add --no-cache --upgrade nginx` line (needed for the healthcheck in 7a.5). CSP: `nginx.conf` has
`map $upstream_http_content_security_policy $api_csp` (Django's header when present, else the fixed API policy) and
`proxy-api.conf` keeps `proxy_hide_header Content-Security-Policy` and adds `add_header Content-Security-Policy $api_csp always`,
so the coursework download keeps its `sandbox` and nginx's own 429/502 pages carry a CSP.

#### 7a.5 Compose (`docker-compose.yml`)

* `x-backend-env`: add `REDIS_TLS: "true"` and `REDIS_TLS_CA_FILE: /run/secrets/internal_ca_cert`.
* `x-backend-secrets`, `migrate.secrets`, `worker.secrets`: add `internal_ca_cert`.
* `backend`: `environment: {<<: *backend-env, GUNICORN_TLS_CERT: /run/secrets/backend_tls_cert, GUNICORN_TLS_KEY: /run/secrets/backend_tls_key, GUNICORN_TLS_CA: /run/secrets/internal_ca_cert}`;
  secrets `*backend-secrets` plus `backend_tls_cert` and `backend_tls_key` (spell the list out; YAML cannot extend an alias list).
* `redis`: `image: redis:7.4.12-alpine@sha256:<digest>` (the running version; resolve the digest with
  `docker buildx imagetools inspect redis:7.4.12-alpine`); `user: "999:1000"`; remove `cap_add` (keep `cap_drop: [ALL]`);
  `tmpfs: ["/data:uid=999,gid=1000,mode=0700"]`; `secrets: [redis_password, internal_ca_cert, redis_tls_cert, redis_tls_key]`;
  ```yaml
  # The real command first reads the password into a variable and exits when the file is empty (`[ -n "$$pw" ] || exit 1`);
  # the healthcheck passes it as REDISCLI_AUTH instead of -a. Abbreviated here:
  command: ["sh", "-c", "exec redis-server --port 0 --tls-port 6379 --tls-cert-file /run/secrets/redis_tls_cert --tls-key-file /run/secrets/redis_tls_key --tls-ca-cert-file /run/secrets/internal_ca_cert --tls-auth-clients no --tls-protocols TLSv1.3 --requirepass \"$$(cat /run/secrets/redis_password)\" --save '' --appendonly no --protected-mode yes"]
  healthcheck:
    test: ["CMD-SHELL", "redis-cli --tls --cacert /run/secrets/internal_ca_cert -h 127.0.0.1 -p 6379 -a \"$$(cat /run/secrets/redis_password)\" --no-auth-warning ping | grep -q PONG"]
  ```
  (interval, timeout and retries as now). The port number stays 6379, so `REDIS_PORT` does not change.
* `nginx`: `secrets: [internal_ca_cert, nginx_client_cert, nginx_client_key]`;
  ```yaml
  healthcheck:   # exercises nginx -> mTLS -> gunicorn; -k only for the loopback edge cert, which is not the hop under test
    # Host 127.0.0.1: the same DJANGO_ALLOWED_HOSTS entry the existing backend healthcheck already relies on.
    test: ["CMD", "curl", "-fsSk", "-o", "/dev/null", "https://127.0.0.1:8443/api/v1/health/"]
    interval: 30s
    timeout: 5s
    retries: 3
    start_period: 20s
    start_interval: 2s
  ```
* `waf.depends_on`: `nginx: {condition: service_healthy}`.
* Top-level `secrets:` add `internal_ca_cert` (`./secrets/tls/internal/ca.crt`), `backend_tls_cert`/`backend_tls_key`
  (`backend.crt`/`.key`), `nginx_client_cert`/`nginx_client_key` (`nginx-client.crt`/`.key`), `redis_tls_cert`/`redis_tls_key`.
  **Never** mount `ca.key` anywhere.
* Header comment: Redis is TLS-only; nginx to backend is mTLS (D42).
* `deploy/compose/loadtest.yml`: add the same seven secret names with `./secrets-loadtest/tls/internal/...` paths.
* `.env.example`: `DB_SSLMODE=verify-full` (it says `prefer` now, which the new prod check refuses).

#### 7a.6 Django settings

`base.py` (cache/Celery block; `import ssl` at the top):
```python
REDIS_TLS = env_bool("REDIS_TLS", False)
REDIS_TLS_CA_FILE = os.environ.get("REDIS_TLS_CA_FILE", "")
if REDIS_HOST:
    _scheme = "rediss" if REDIS_TLS else "redis"
    REDIS_URL = f"{_scheme}://{_auth}{REDIS_HOST}:{os.environ.get('REDIS_PORT', '6379')}"
    _redis_tls = {"ssl_cert_reqs": "required", "ssl_ca_certs": REDIS_TLS_CA_FILE,
                  "ssl_check_hostname": True, "ssl_min_version": ssl.TLSVersion.TLSv1_3} if REDIS_TLS else {}
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.redis.RedisCache",
                          "LOCATION": f"{REDIS_URL}/0", "OPTIONS": dict(_redis_tls)}}
    CELERY_BROKER_URL = f"{REDIS_URL}/1"
    if REDIS_TLS:
        CELERY_BROKER_USE_SSL = {**_redis_tls, "ssl_cert_reqs": ssl.CERT_REQUIRED}
```
(Django's `RedisCache` passes OPTIONS to `ConnectionPool.from_url`; kombu 5.7 passes `broker_use_ssl` keys straight to
redis-py's `SSLConnection`, which in 8.1 accepts all four keys.) `prod.py`, after the `_required` loop:
* `REDIS_TLS` false: `ImproperlyConfigured("REDIS_TLS must be true in production (D42)")`;
* `REDIS_TLS_CA_FILE` empty or not a file: `ImproperlyConfigured("REDIS_TLS_CA_FILE must name the internal CA file")`;
* `DATABASES["default"]["OPTIONS"]["sslmode"] != "verify-full"` or no `sslrootcert`:
  `ImproperlyConfigured("DB_SSLMODE must be verify-full with DB_SSLROOTCERT in production")`.

#### 7a.7 Tests

* `test_prod_settings.py`: `_import_prod` defaults gain `REDIS_TLS=true`, `REDIS_TLS_CA_FILE=<tmp file>`,
  `DB_SSLMODE=verify-full` and `DB_SSLROOTCERT=<tmp file>` (write dummy PEM files to `tmp_path`). New tests: refuses
  `REDIS_TLS` unset or false; refuses a missing CA file; refuses `DB_SSLMODE=prefer` and `require`; with TLS on,
  `CACHES["default"]["LOCATION"]` starts with `rediss://`, the OPTIONS hold `ssl_cert_reqs == "required"`,
  `ssl_check_hostname is True` and `ssl_min_version == TLSv1_3`, and `CELERY_BROKER_USE_SSL["ssl_cert_reqs"] == ssl.CERT_REQUIRED`.
  Check `test_demo_tools.py` too (it imports `config.settings.demo`) and add the same env there if needed.
* `test_internal_tls.py` (new):
  * `runpy.run_path("gunicorn.conf.py")` in a subprocess: without env it raises `RuntimeError`; with
    `GUNICORN_ALLOW_PLAINTEXT=true` it loads; with the three TLS vars pointing at files it gives `cert_reqs == CERT_REQUIRED`,
    and `ssl_context(conf, factory)` returns a context with `minimum_version == TLSv1_3`.
  * **Live mTLS test** (skip when `sys.platform == "win32"`, because gunicorn needs fcntl; it runs in the Postgres test
    container): generate a CA, a server leaf (SAN `IP:127.0.0.1`, serverAuth), a client leaf (clientAuth) and a
    serverAuth-only leaf with `cryptography` in `tmp_path`. Start `gunicorn -c <repo>/backend/gunicorn.conf.py -b 127.0.0.1:<free port> --chdir <tmp> app:app`
    with a 5-line WSGI app returning 200. Assert: (1) client cert gives 200 over TLS 1.3; (2) no client cert fails
    (`ssl.SSLError` or connection reset on first read); (3) the serverAuth-only cert used as a client fails;
    (4) `maximum_version = TLSv1_2` fails the handshake; (5) plain HTTP gets no 200. Terminate the process in `finally`.
    This closes the RTM residual "no automated TLS test in the suite".
* `deploy/scripts/check-internal-tls.sh [PROJECT]` (new; default `securelearn`; uses `docker compose -p "$PROJECT"`
  and plain `docker run` on the project's networks; prints PASS/FAIL per line and exits non-zero on any FAIL):
  T1 backend `127.0.0.1:8000` plain HTTP gets no 200 · T2 TLS without a client cert is refused · T3 a TLS 1.2-only client is
  refused · T4 a throwaway `securelearn-backend:local` container on `<project>_app` presenting `redis.crt` is refused ·
  T5 the same container presenting `nginx-client.crt` gets 200 · T6 nginx health status is `healthy` · T7
  `redis-cli -p 6379 ping` without `--tls` gets no PONG · T8 a TLS 1.2-only client to `redis:6379` is refused · T9 redis-py
  to the Redis container **IP** (not in the SAN) with `ssl_check_hostname=True` fails certificate verification · T10 from the
  backend, `SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()` gives `t` and `TLSv1.3` · T11 negotiated
  protocol printed for gunicorn, Redis and Postgres (all `TLSv1.3`) · T12 `docker compose exec redis id -u` gives `999`.
  The cert files for T4 and T5 are read from `./secrets/tls/internal` (or `./secrets-loadtest/...` when PROJECT is the
  load-test project; use its image tag `securelearn-loadtest-backend:local` there).

#### 7a.8 Rollout (rehearse it all on `securelearn-loadtest` first, L1)

1. **Prep, no impact:** run `init-secrets.sh` for both directories (7a.1); run `gen-internal-certs.sh --check`; tag the
   rollback images (L2).
2. **Build, no impact:** `docker compose $LIVE build migrate nginx` (`backend` and `worker` have no `build:`; they use the image
   `migrate` builds, tagged `securelearn-backend:local`). Confirm the new image carries the healthcheck before any window:
   `docker run --rm --entrypoint ls securelearn-backend:local /app/healthcheck.py` (Git Bash: prefix `MSYS_NO_PATHCONV=1`). Running containers keep their old image.
   The rollback tags `securelearn-backend:pre-wp7a`, `securelearn-worker:pre-wp7a` and `securelearn-nginx:pre-wp7a` were taken
   from the running containers before the build and must not be overwritten.
3. **Window (quiet hour; announce "you will be signed out once"):**
   1. `docker compose $LIVE up -d --no-deps redis`. Redis comes back TLS-only. Every session ends here (fact 5).
   2. `docker compose $LIVE up -d --no-deps backend worker`, then wait until
      `docker inspect -f '{{.State.Health.Status}}' securelearn-backend-1` is `healthy` (poll every 2 s, give up after 120 s
      and roll back). **Gate before nginx:** a Django cache set/get from the backend over Redis TLS
      (`docker exec securelearn-backend-1 python -c "import django; django.setup(); from django.core.cache import cache; cache.set('g','ok',30); assert cache.get('g')=='ok'"`)
      and `docker exec securelearn-worker-1 celery -A config inspect ping -t 10` answering `pong`. If either fails, roll back (step 5).
   3. `docker compose $LIVE up -d --no-deps nginx`, wait for `healthy`, then `docker compose $LIVE up -d --no-deps waf`.
   Expected gap: about 20 to 40 s of 502s at the Cloudflare edge, between steps i and iii.
4. **Verify:** L4 smoke tests, then `sh deploy/scripts/check-internal-tls.sh securelearn`. All PASS.
5. **Rollback** (any failure in 3 or 4): `docker tag securelearn-backend:pre-wp7a securelearn-backend:local` (the same for
   nginx), `git checkout <pre-WP7a commit> -- docker-compose.yml deploy/compose deploy/nginx backend/gunicorn.conf.py backend/Dockerfile backend/config`,
   then `docker compose $LIVE up -d --no-deps redis backend worker nginx waf`. That signs everyone out again; about 1 minute.
6. `migrate` keeps its old container until the next deployment. Its next run picks up `REDIS_TLS` and the CA secret.

#### Acceptance criteria (WP7a)

* All three test commands (section 0 rule 6) are green, including the live mTLS test in the Postgres test container.
* `check-internal-tls.sh` reports all PASS on the load-test project and then on the live project.
* After cutover the public site passes L4. A coursework upload reaches CLEAN.
* `gen-internal-certs.sh --check` exits 0 for `secrets` and `secrets-loadtest`. No `ca.key` is mounted in any container
  (`docker compose $LIVE config | grep -c ca.key` gives 0).
* Evidence: `docs/evidence/<date>-internal-tls.md` with the check output (no keys or passwords). Write it only after the
  other work in `docs/evidence/` has finished (ask the project lead).

---------------------------------------------------------------------------------------------------

### WP7b: Encrypt grade free text (M07-02) and close the Bandit gap

**SRS:** M07-02; SAST evidence for M05-01. **Decision:** D43.

**Frozen-file approvals:** `backend/apps/assessment/models.py`, new `backend/apps/assessment/migrations/0005_encrypt_grade_free_text.py`,
`backend/apps/core/management/commands/rotate_field_keys.py`, `backend/apps/rbac/catalogue.py` (B101 only),
`backend/apps/accounts/models.py` and `backend/apps/accounts/services/sessions.py` (one `# nosec B105` comment each, nothing else),
`backend/apps/core/tests/test_postgres_controls.py` (line 118 only), new `backend/apps/core/tests/test_crypto_grade_text.py`.
(Not frozen: `apps/assessment/serializers.py`, `deploy/postgres/pgaudit-grants.sql`, docs.) **No new dependency. No API change.**

#### 7b.1 Models (`apps/assessment/models.py`)

* `GradeHistory.reason = EncryptedTextField(db_column="reason_enc")`; constraint `grade_history_reason_required`
  becomes `CheckConstraint(condition=Q(reason__isnull=False), name="grade_history_reason_required")`.
* `GradeChangeRequest.reason = EncryptedTextField(db_column="reason_enc")`; `grade_requests_reason_required` becomes
  `Q(reason__isnull=False)`. `GradeChangeRequest.decision_note = EncryptedTextField(db_column="decision_note_enc")`
  (NULL when empty).
* Behaviour kept: an empty reason is stored as NULL by `EncryptedTextField.pre_save`, so the CHECK still raises
  `IntegrityError` (the existing `test_constraints.py` assertion keeps passing). `.update(reason=<str>)` now raises
  `TypeError` before reaching the DB (fail closed, documented field behaviour).

#### 7b.2 Migration `0005_encrypt_grade_free_text.py` (reversible; one atomic migration)

Forward operations, in this order:
1. `RemoveConstraint` `grade_history_reason_required` and `grade_requests_reason_required`.
2. `AddField` `gradehistory.reason_ciphertext`, `gradechangerequest.reason_ciphertext` and
   `gradechangerequest.decision_note_ciphertext`, each `EncryptedTextField(db_column="<name>_enc")` (nullable).
3. `RunPython(encrypt_forward, decrypt_reverse)`:
   * On PostgreSQL only (`schema_editor.connection.vendor == "postgresql"`), first
     `ALTER TABLE grade_history DISABLE TRIGGER grade_history_insert_only` and, at the end of the function (also in its
     reverse), `ENABLE TRIGGER`. This is inside the migration transaction, so no other session ever sees the trigger
     disabled, and pgAudit logs both statements (`pgaudit.log=ddl`). The migration runs as `lms_migrate`, the table owner.
   * For each table, batches of 500 by pk: read `(pk, <plaintext column>)` with `values_list`, compute
     `crypto.encrypt(text, f"{table}.{column}|{pk}".encode())` with the **final** column names (`grade_history.reason_enc`,
     `grade_change_requests.reason_enc`, `grade_change_requests.decision_note_enc`), so the AAD matches
     `EncryptedTextField.aad_for` after the rename. Write with `filter(pk=pk).update(<x>_ciphertext=<bytes>)`.
     Empty `decision_note` stays NULL. Never log values.
   * `decrypt_reverse` does the opposite (`crypto.decrypt` with the same AAD; NULL becomes `""`).
4. `AlterField` the three old plaintext fields to `TextField(null=True, blank=True, default="")`. Without this, the
   reverse `RemoveField` re-adds a NOT NULL column with no default and fails on existing rows.
5. `RemoveField` the three old plaintext fields.
6. `RenameField` `reason_ciphertext` to `reason` (both models) and `decision_note_ciphertext` to `decision_note`. The
   `db_column` is unchanged, so there is no SQL.
7. `AddConstraint` the two new CHECKs (7b.1).

#### 7b.3 Key rotation with an insert-only table (`rotate_field_keys.py`)

* Module constant `INSERT_ONLY_TRIGGERS = {"grade_history": "grade_history_insert_only"}`.
* For a model whose `db_table` is in it, on PostgreSQL: if `current_user` owns the table
  (`SELECT pg_get_userbyid(relowner) = current_user FROM pg_class WHERE oid = %s::regclass`), each batch transaction runs
  `ALTER TABLE ... DISABLE TRIGGER <name>` before its updates and `ENABLE TRIGGER <name>` after them, in the same
  `transaction.atomic()`. If it does not own the table (the backend runs as `lms_app`), skip that column, count the rows
  that need rotation as `skipped_insert_only`, and at the end raise
  `CommandError("grade_history needs the table owner: docker compose run --rm migrate python manage.py rotate_field_keys")`.
  The CAS update, audit row and no-logging rules are unchanged. Add `skipped_insert_only` to the summary and the audit `object_id`.
* SQLite (no trigger): rotate normally.
* `docs/ops/key-rotation.md` step 5: run the command once as now (backend), then once through the `migrate` service; `--report` must
  show no rows on the old key id before the old key is removed.

#### 7b.4 Serializers and audit coverage

* `GradeHistorySerializer`: declare `reason = serializers.CharField(read_only=True)`.
* `GradeRequestSerializer`: declare `reason = serializers.CharField(read_only=True)` and
  `decision_note = serializers.SerializerMethodField()` with `get_decision_note(obj) -> str: return obj.decision_note or ""`.
  The JSON shape is unchanged (`decision_note` stays a string; `frontend/src/features/assessment/types.ts:154`).
  Without explicit fields, DRF's `ModelField` fallback would call `value_to_string` and return base64 ciphertext or raise.
* `deploy/postgres/pgaudit-grants.sql`: add `'grade_change_requests'` to the table array.

#### 7b.5 Tests

* `test_crypto_grade_text.py` (new, SQLite and Postgres): create an appeal and decide it through the services; raw
  `SELECT reason_enc, decision_note_enc FROM grade_change_requests` and `SELECT reason_enc FROM grade_history` return bytes
  that do not contain the plaintext; the model attributes return the plaintext; a ciphertext copied to another row fails to
  decrypt (AAD binding).
* API (`apps/assessment/tests/`, new test functions): POST appeal, then GET `grade-requests/` returns the same `reason` and
  `decision_note == ""` (a string, not null); after a decision the note round-trips; `grades/{id}/history/` shows the
  combined reason in plaintext.
* Migration test (new, both backends) using `django.db.migrations.executor.MigrationExecutor`: migrate `assessment` to `0004`,
  insert one `grade_history` row and one `grade_change_requests` row (with and without `decision_note`) through the historical
  models, migrate to `0005`, assert the decrypted values match and the old columns are gone; migrate back to `0004`, assert the
  plaintext is restored. On Postgres also assert `tgenabled = 'O'` for `grade_history_insert_only` after both directions.
* Rotation (Postgres only, `postgres_only` fixture): encrypt a `grade_history` row under `test0`, run `rotate_field_keys`;
  the row is now on `test1` and the trigger is enabled. Patch the ownership check to return False: `CommandError` mentions
  `migrate`, and nothing was changed.
* `test_postgres_controls.py:118`: `update(reason="rewritten")` becomes `update(new_score=2)` (the trigger is still what
  is asserted). Say so in the hand-back.

#### 7b.6 Bandit

* `catalogue.py:197`: replace the `assert` with
  `if not (set(ROLE_PERMISSIONS) == set(ROLES) == set(ROLE_ALLOWED_SCOPES)): raise ValueError("ROLE_PERMISSIONS, ROLES and ROLE_ALLOWED_SCOPES must list the same roles")`.
  This is a real (minor) defect: under `python -O`, `sync_rbac` would skip the check. New test file
  `apps/rbac/tests/test_catalogue_validation.py`: monkeypatch `ROLE_ALLOWED_SCOPES` with an extra role, and
  `validate_catalogue()` raises `ValueError`.
* `accounts/models.py:152` and `accounts/services/sessions.py:106`: append `  # nosec B105 -- enum label / OAuth token_type, not a secret`.
* Evidence: `docs/evidence/scans/<date>/bandit-before.{txt,json}` (current tree) and `bandit-after.{txt,json,exitcode}`, both
  `bandit -r backend/apps backend/config -x '*/tests/*,*/migrations/*'` **without** `-ll`, plus the CI-gate run with `-ll`.
  Expect 0 issues after. Write them once the other work in `docs/evidence/` is done.
* RTM: M05-01 residual and section 5 item 5 say "0 High-severity findings (the 2026-11-19 'High: 1' was a confidence
  count); re-run <date> clean". Also update the Security Evaluation Report wherever it repeats the claim.

#### 7b.7 Deployment

`docker compose $LIVE build backend`, then `docker compose $LIVE run --rm migrate`, then
`docker compose $LIVE up -d --no-deps pgaudit-grants`, then `docker compose $LIVE up -d --no-deps backend worker`. Between
the migration and the backend restart, about 20 s, the old code's grade-request and grade-history endpoints return 500.
Nothing else is affected, and sessions survive (Redis is untouched). The migration sets `lock_timeout = '5s'`: if it
fails with a lock timeout, it rolled back cleanly (nothing changed, trigger still enabled), so retry
`docker compose $LIVE run --rm --no-deps migrate`. **Rollback:** with the **new** image still in place,
`docker compose $LIVE run --rm migrate python manage.py migrate assessment 0004`, then retag `:pre-wp7b` and
`up -d --no-deps backend worker`. If WP7a has landed first, `migrate` needs the WP7a secrets; it has them, because the
`run` uses the current compose file.

#### Acceptance criteria (WP7b)

* All three test commands are green. The review checks pass, and a separate design review covers the diff (crypto, migration and DB code
  need both).
* On the live DB after deployment: `information_schema.columns` shows `reason_enc`/`decision_note_enc` (`bytea`) and no
  plaintext `reason`/`decision_note` column on either table; `SELECT count(*) FROM grade_change_requests WHERE reason_enc IS NULL`
  gives 0; the UI shows appeal reasons and notes as before.
* `rotate_field_keys --report` lists the three new columns.
* Bandit after the fix: 0 issues at any severity; the CI gate exits 0.

---------------------------------------------------------------------------------------------------

### WP7c: MinIO warm tier with Object Lock, backup replication, tier documentation

**SRS:** M09-01, M09-02. **Decisions:** D44, D45 (restore replays erasures). **Depends on:** WP7a (internal CA and the `minio` leaf).

**Frozen-file approvals:** `backend/apps/audit/management/commands/record_backup_event.py` (add one KIND). (Not frozen:
`apps/audit/dashboard.py`, `frontend/src/features/audit/**`, `deploy/**`, `docker-compose.yml`, docs.) **No new pip or npm dependency.**
**New images:** `cgr.dev/chainguard/minio:latest-dev` and `cgr.dev/chainguard/minio-client:latest-dev`, each pinned by
`@sha256:` digest. Resolve them at implementation time with `docker buildx imagetools inspect <ref>` and record the digest
and date in a comment. The `-dev` variants are needed for `/bin/sh`. **Fallback** only if the Chainguard images cannot be
pulled: `quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z` and `quay.io/minio/mc:RELEASE.2025-08-13T08-35-41Z`, by digest.
Record in D44 that this server build predates the CVE-2025-62506 fix (IAM privilege escalation). Its impact is bounded:
COMPLIANCE locks cannot be lifted by any credential, and MinIO is reachable only on `storage`. Scan whichever image is
used with Trivy and record the result.

#### 7c.1 Files

* `deploy/minio/Dockerfile` (new): `FROM cgr.dev/chainguard/minio:latest-dev@sha256:<digest>`; `USER root`;
  `RUN apk add --no-cache curl && mkdir -p /data /certs/CAs && chown 65532:65532 /data`; `USER 65532`. (The named volume
  inherits `/data` ownership on first use, the same trick as the backend uploads volume.) Check:
  `docker run --rm --entrypoint sh securelearn-minio:local -c 'command -v minio curl'`.
* `deploy/minio/backup-writer-policy.json` (new):
  `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions","s3:GetBucketLocation","s3:GetBucketObjectLockConfiguration"],"Resource":["arn:aws:s3:::securelearn-backups"]},{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:GetObjectVersion","s3:GetObjectRetention"],"Resource":["arn:aws:s3:::securelearn-backups/*"]}]}`.
  No delete, no `PutObjectRetention`, no `PutObjectLegalHold`, no `BypassGovernanceRetention`, no admin.
* `deploy/minio/lifecycle.json` (new):
  `{"Rules":[{"ID":"expire-after-35d","Status":"Enabled","Filter":{"Prefix":""},"Expiration":{"Days":35},"NoncurrentVersionExpiration":{"NoncurrentDays":1}}]}`.
* `deploy/minio/init.sh` (new, runs in `minio-init`, `set -eu`, never echoes secrets):
  1. `export MC_HOST_warm="https://$(cat /run/secrets/minio_root_user):$(cat /run/secrets/minio_root_password)@minio:9000"`;
     `MC="mc --config-dir /tmp/mc --quiet --no-color"`.
  2. Wait for `$MC ready warm`, or poll `$MC admin info warm` every 2 s, for up to 120 s.
  3. `$MC mb --ignore-existing --with-lock warm/securelearn-backups`.
  4. `$MC retention set --default COMPLIANCE 30d warm/securelearn-backups`, then confirm that `$MC retention info --default
     warm/securelearn-backups` reports COMPLIANCE and 30 days. If the bucket exists without lock, the set fails and init exits non-zero.
  5. `$MC ilm import warm/securelearn-backups < /init/lifecycle.json` (it replaces the whole configuration, so it is idempotent).
  6. `$MC quota set warm/securelearn-backups --size "${WARM_QUOTA:-20GiB}"`. (default 20 GiB; at most 25% of free space on the Docker disk)
  7. `$MC admin policy create warm securelearn-backup-writer /init/backup-writer-policy.json`;
     add the user with the keys piped on stdin, so no secret is on a command line: `printf '%s\n%s\n' "$AK" "$SK" | $MC admin user add warm` (mc prompts for access key then secret key);
     attach the policy unless `$MC admin user info warm <ak> --json` already lists it.
  8. Print `minio-init OK` (bucket name, mode and days only).
  Verify the exact `mc` sub-command syntax against the pinned `mc --help` (flags moved between mc releases); the
  resulting state above is what is required.
* `deploy/backup/mc-transfer.sh` (new, runs in `mc-backup` as uid 0 with no capabilities):
  `put REL...` / `get REL...`. Every `REL` must match `^(dumps|base)/[A-Za-z0-9._-]+$` and must not contain `..`, else exit 2.
  `get [--version-id ID] REL`: copy `REL` (that version, UUID only) and the latest `REL.sig` and `REL.sha256` to `/restore/`; `versions REL` lists versions. `put` first refuses (exit 3) unless the bucket default is COMPLIANCE for at least 30 days. Paths are checked with `case` patterns.
  then require that `mc retention info --json warm/securelearn-backups/REL` reports COMPLIANCE (exit 3 if not).
  `get`: copy `REL`, `REL.sig` and `REL.sha256` to `/restore/`.
* `deploy/backup/common.sh`: add
  `replicate_warm()`. If `${WARM_TIER:-0}` is not `1`, log "warm tier disabled" and return 0. Otherwise strip the
  `"$BACKUP_DIR/"` prefix from each argument and run `dc run --rm -T -v "$BACKUP_DIR:/backup:ro" mc-backup put <rel...>`.
  Return its status, and log `copied to warm tier (object lock)` or `ERROR warm tier upload failed`.
* `pg-dump-nightly.sh`: after `replicate ...` call `replicate_warm` with the same nine files. Keep `warm_rc`. After
  `ok=1; record_backup dump ok ...`, record `record_backup warm_copy ok <dump sha>` or `record_backup warm_copy failed`, then
  `exit "$warm_rc"` (a warm failure never hides a good local dump, but the systemd unit fails visibly).
  `base-backup.sh`: `replicate_warm "$out" "$out.sha256"`; same exit handling, without a dashboard event. `wal-ship.sh`: unchanged (D44 deviation 3).
* `deploy/backup/fetch-warm.sh REL DESTDIR` (new): `dc run --rm -T -v "$DESTDIR:/restore" mc-backup get "$REL"`, then
  `sha256sum -c`. The signature is verified by `restore.sh` as today.
* `deploy/backup/backup.env.example`: `WARM_TIER=1` (`0` = skip).
* `record_backup_event.py`: `KINDS = ("dump", "base", "restore_test", "warm_copy")` (help text too). `apps/audit/dashboard.py`:
  `"warm_copy": _backup_status("warm_copy", now, DUMP_MAX_AGE)`. `SecurityDashboardPage.tsx`: type gains `warm_copy: BackupStatus`,
  plus a line `<BackupLine label="Immutable copy (MinIO, object lock)" status={d.backups.warm_copy} />`; update the test fixture
  and `test_dashboard.py` (`warm_copy` OK, STALE, FAILED, UNKNOWN like the dump line).

#### 7c.2 Compose (`docker-compose.yml`)

```yaml
  minio:                         # profile `storage`: warm tier, Object Lock bucket for backups (D44)
    profiles: ["storage"]
    build: {context: ., dockerfile: deploy/minio/Dockerfile}
    image: securelearn-minio:local
    <<: *hardening
    user: "65532:65532"
    command: ["server", "/data", "--address", ":9000", "--certs-dir", "/certs"]
    environment:
      MINIO_ROOT_USER_FILE: /run/secrets/minio_root_user
      MINIO_ROOT_PASSWORD_FILE: /run/secrets/minio_root_password
      MINIO_BROWSER: "off"
    secrets: [minio_root_user, minio_root_password]
    volumes:
      - minio_data:/data
      - {type: bind, source: ./secrets/tls/internal/minio.crt, target: /certs/public.crt, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: ./secrets/tls/internal/minio.key, target: /certs/private.key, read_only: true, bind: {create_host_path: false}}
      - {type: bind, source: ./secrets/tls/internal/ca.crt, target: /certs/CAs/ca.crt, read_only: true, bind: {create_host_path: false}}
    tmpfs: [/tmp]
    networks: [storage]
    pids_limit: 200
    mem_limit: 1g
    healthcheck:
      test: ["CMD", "curl", "-fsS", "--cacert", "/certs/CAs/ca.crt", "https://127.0.0.1:9000/minio/health/live"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 30s
      start_interval: 2s

  minio-init:                    # one-shot: bucket with Object Lock, retention, lifecycle, quota, backup-writer user
    profiles: ["storage"]
    image: cgr.dev/chainguard/minio-client:latest-dev@sha256:<digest>
    <<: *hardening
    restart: "no"
    user: "65532:65532"
    entrypoint: ["/bin/sh", "/init/init.sh"]
    environment: {SSL_CERT_FILE: /run/secrets/internal_ca_cert}   # Go trusts only the internal CA here
    secrets: [internal_ca_cert, minio_root_user, minio_root_password, minio_backup_access_key, minio_backup_secret_key]
    volumes:
      - ./deploy/minio/init.sh:/init/init.sh:ro
      - ./deploy/minio/backup-writer-policy.json:/init/backup-writer-policy.json:ro
      - ./deploy/minio/lifecycle.json:/init/lifecycle.json:ro
    tmpfs: [/tmp]
    networks: [storage]
    depends_on: {minio: {condition: service_healthy}}

  mc-backup:                     # run by the host backup scripts only (docker compose run --rm ...)
    profiles: ["backup"]
    image: cgr.dev/chainguard/minio-client:latest-dev@sha256:<digest>
    <<: *hardening
    restart: "no"
    user: "0:0"                  # reads root-owned 0600 backup files through a read-only mount; no capabilities
    entrypoint: ["/bin/sh", "/scripts/mc-transfer.sh"]
    environment: {SSL_CERT_FILE: /run/secrets/internal_ca_cert}
    secrets: [internal_ca_cert, minio_backup_access_key, minio_backup_secret_key]
    volumes: ["./deploy/backup/mc-transfer.sh:/scripts/mc-transfer.sh:ro"]
    tmpfs: [/tmp]
    networks: [storage]
```
Networks: `storage: {internal: true}`. Volumes: `minio_data: {}`. Secrets: `minio_root_user`, `minio_root_password`,
`minio_backup_access_key`, `minio_backup_secret_key` (`./secrets/<name>`). `init-secrets.sh`: `gen minio_root_user 20`,
`gen minio_root_password 48`, `gen minio_backup_access_key 20`, `gen minio_backup_secret_key 48` (alphanumeric, so safe in
`MC_HOST_` URLs). `loadtest.yml`: add `minio`, `minio-init` and `mc-backup` to the `never-in-loadtest` overrides, give `storage`
the subnet `172.31.247.0/24`, and map the four secrets to `./secrets-loadtest/`. `prod.yml` header command and
`docs/ops/deploy.md`: add `--profile storage`. Nothing joins `storage` except these three services; backend, worker and nginx do not.

#### 7c.3 Documentation

* `docs/ops/backup-restore.md`: a new **"Storage tiers"** section (hot, warm, cold, cloud/static table from D44, with what lives
  where, retention and who can delete); the warm-tier install (`up -d minio minio-init` with `--profile storage`); the
  **restore from warm** procedure (`fetch-warm.sh dumps/<file> /srv/restore`, then `restore.sh`); the **erasure replay**
  step (D45) as a mandatory checklist item before reopening after any restore; the WORM verification commands from the acceptance list below.
* `docs/ops/vault.md`: production renders the four MinIO secrets and the internal TLS leaves from Vault (KV and PKI), with the same file names.
* `docs/ops/key-rotation.md`: internal certificate renewal (`gen-internal-certs.sh --renew <leaf>`, then recreate that one service);
  CA rollover (put the old and new CA in `ca.crt` during overlap); rotation of the MinIO backup-writer key (`mc admin user add` with the new
  secret, then update the file).

#### Acceptance criteria (WP7c)

* `docker compose $LIVE --profile storage up -d minio minio-init`: `minio` is healthy and `minio-init` exits 0. Nothing else is recreated
  (`docker compose ps` shows the same container start times for backend, nginx, redis and postgres).
* No published port: `docker compose $LIVE --profile storage config` shows no `ports:` on minio. From the backend container,
  `minio` does not resolve and cannot be reached (it is not on `storage`).
* A manual run of `pg-dump-nightly.sh` (on the backup host, or Git Bash as in the 2026-11-29 drill) uploads 9 objects; `mc retention
  info` on each shows COMPLIANCE with a retain-until about 30 days ahead; the dashboard shows "Immutable copy" OK.
* **WORM proofs**, recorded with their exact error text:
  (1) the backup writer cannot `mc rm` an object (AccessDenied);
  (2) **root** cannot `mc rm --version-id <id>` a locked version ("WORM protected" or "object is locked");
  (3) root cannot shorten (`mc retention set COMPLIANCE 1d`) or clear the retention;
  (4) root cannot `mc rb --force` the bucket;
  (5) the writer cannot call `mc admin user list`;
  (6) a `put` of an existing name creates a new version and the old version is still there.
* **Restore from warm:** `fetch-warm.sh` for last night's dump, then `restore.sh` scratch mode succeeds (signature, AES256 check,
  verification) and records `restore_test ok`. Time it against RTO 4 h.
* Trivy image scan of the two images is recorded. Shellcheck is clean on the new and changed scripts. All three test
  commands are green (dashboard and command changes).

---------------------------------------------------------------------------------------------------

### 7.3 RTM rows after WP7 (update `docs/RTM.md` when each WP lands)

| Row | Now | After | Change in the Verification column |
|---|---|---|---|
| M07-01 | Met with deviation | Met with deviation (clamd, Mailpit only) | `test_internal_tls.py`, `check-internal-tls.sh` output |
| M08-03 | Partial | Met with deviation (D42) | same |
| 5.1 | Met with deviation | Met | same plus network membership (gateway tier not on `data`) |
| M07-02 | Partial | Met with deviation (D43) | `test_crypto_grade_text.py`, migration test |
| M09-01 | Not implemented | Met with deviation (D44) | WP7c tier docs and compose |
| M09-02 | Partial | Met with deviation (D44) | WORM proofs, restore-from-warm drill |
| M06-07, M07-05 | Not implemented | Not implemented (D45) | justification cites D45 |
| M05-01 residual, section 5 items 4 and 5 | Bandit "High" | 0 High; D42 to D45 recorded | Bandit before/after evidence |
| L5, L6 layer rows | deviations cite "no mTLS", "no cloud object store" | cite D42, D44 | |

### 7.4 Residual risks (append to section 4 and SPEC.md section 13)

11. **Same-host WORM** (D44): host root can still destroy the MinIO volume or change the clock; the offline drive is the last line.
12. **Plaintext internal hops left:** worker to clamd (no TLS in clamd) and the temporary Mailpit SMTP hop (R19).
13. **Grades have no RLS**; numeric scores are plaintext (D43). A bug in an app-side scope check is caught by tests and
    pgAudit, not by the database.
14. **Internal certificates expire after 397 days**, and the CA key sits in `./secrets` on the host (production: Vault PKI with an
    offline root). `--check` belongs in the monthly ops checklist.
15. **WP7a cutover** signs every user out once, and so does any later Redis restart (fact 5). A Redis restart also resets the
    login and rate-limit counters (brute-force back-off, DRF throttles, lockout windows start again) and drops the jti deny-list, so
    a revoked access token is accepted again until it expires (at most 15 minutes).
16. **Erasure and immutable backups** (D45): erased data persists for at most 35 days in encrypted backups. Restore requires the
    manual erasure replay.
17. **MinIO upstream is in maintenance mode**: security fixes depend on Chainguard's rebuilds. Re-pin the digest monthly.

### 7.5 Documentation that becomes stale (update after the relevant WP lands)

| File | Statement | After |
|---|---|---|
| `docker-compose.yml` header | network list (no `storage`), Redis "password-protected" only | WP7a, WP7c |
| `docs/SPEC.md` sections 3, 4, 10, 13 | plain nginx-to-gunicorn and Redis hops; no internal CA; no MinIO | WP7a, WP7c |
| `docs/SPEC.md` section 7 | `grade_history.reason`, `grade_change_requests.reason/decision_note` as TEXT (now `*_enc` BYTEA) | WP7b |
| `docs/ops/deploy.md`, `hardening.md` | cert generation, `--profile storage`, Redis non-root | WP7a, WP7c |
| `docs/ops/key-rotation.md` | rotation as `lms_app` only; no internal-cert procedure | WP7a, WP7b |
| `docs/ops/backup-restore.md` | copies list (no warm tier), no erasure replay | WP7c |
| `docs/RTM.md` | rows in 7.3; "Not implemented P3" header line; section 5 items 4 and 5 | all |
| `docs/REPORT.md`, Security Evaluation Report, risk register R05, R07, R14, R18 | internal links plain; no WORM; Bandit "High" | all |
