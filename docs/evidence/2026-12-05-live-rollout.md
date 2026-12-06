# Live rollout verification, securelearn.online (2026-12-05)

Verified read-only: `docker inspect/exec/logs`, normal HTTPS usage as the demo student. No live container was restarted during verification. Secrets, tokens and cookie values are redacted.

## Timeline (UTC)
- 20:41 migrations applied (6 migrations).
- about 20:50 cutover script run with the gates confirmed by the user; backend, worker, redis, nginx, waf, clamav, freshclam, minio, minio-init recreated.
- 20:52-20:53 freshclam updated `daily.cld` (v28202), clamd came up. clamav restarted several times with a `chown ... Permission denied` error on the fresh signature volume until freshclam finished the first signature download (about 20:53 UTC), then became healthy without intervention.
- about 20:55-21:00 verification below.

## Results
| # | Check | Result |
|---|---|---|
| 1 | Services | PASS |
| 2 | check-internal-tls.sh | PASS (T1-T15b, see 2026-12-05-internal-tls.md) |
| 3 | Public health, headers, TLS versions | PASS |
| 4 | Auth flow | PASS |
| 5 | Upload / AV | BLOCKED (end-to-end), scanner verified separately |
| 6 | Transcript | PASS (rows empty, see note) |
| 7 | Dashboard | SKIPPED |
| 8 | MinIO | PASS |

### 1 Services
All healthy: backend, nginx, waf, redis, postgres, cloudflared, clamav, freshclam, minio, mailpit. worker is Up (it has no healthcheck; `celery inspect ping` answered in the TLS check T14). minio-init, migrate, pgaudit-grants exited 0. Backend env `GUNICORN_WORKERS=8`, gunicorn serves TLS (`GUNICORN_TLS_*`). Redis image `redis:7.4.12-alpine`, started with `--port 0 --tls-port 6379 --tls-protocols TLSv1.3 --tls-auth-clients no --requirepass <from secret>` (plain port disabled).
minio-init log tail: `minio-init OK: bucket=securelearn-backups mode=COMPLIANCE days=30`.

### 3 Public
- `GET /api/v1/health/` 200. HTTP on port 80 answers 301 to https.
- `/` headers: `strict-transport-security: max-age=63072000; includeSubDomains; preload`, CSP with `frame-ancestors 'none'`, `default-src 'self'`, `object-src 'none'`, `referrer-policy: no-referrer`, `x-content-type-options: nosniff`, `x-frame-options: DENY`, permissions-policy.
- API route (`/api/v1/health/` via HEAD, 405): same HSTS, `referrer-policy: no-referrer`, nosniff, `x-frame-options: DENY`, `cache-control: no-store`, CSP `frame-ancestors 'none'; default-src 'none'; base-uri 'none'; form-action 'none'`.
- TLS versions offered by the public edge (Cloudflare): TLS 1.0 and 1.1 refused, TLS 1.2 and 1.3 accepted.

### 4 Auth flow (demo student, Origin https://securelearn.online)
login 200 with `access_token`; cookies `__Host-refresh_token` (HttpOnly, Path=/, SameSite=Strict, Secure, no Max-Age so a session cookie), `__Host-sl_session` (HttpOnly, Path=/, Strict, Secure), `__Host-sl_csrf` (HttpOnly, Path=/, Strict, Secure, Max-Age 364 days). The CSRF token must be fetched again after login (first refresh attempt with the pre-login token returned 403, correct behaviour). `GET /auth/me/` with bearer 200, without 401. `POST /auth/refresh/` 200, new access token and rotated refresh cookie, `me` 200 afterwards. Logout 204. Refresh after logout 401.

### 5 Upload and antivirus: BLOCKED end to end
The only assignment visible to the demo student (CS101 "This is a test", due 2026-11-19) has a PUBLISHED grade for that student, so `POST .../assignments/<id>/files/` returned 409 "This assignment has been graded; the submission is locked." MA101 has no assignments, and staff accounts need MFA (instructor creation of a new assignment was not attempted). No file was stored. The download headers (attachment, CSP sandbox, nosniff) and the INFECTED download 409 were therefore NOT exercised.
Partial evidence: inside the live worker container the application's own scanner (`get_scanner().scan_path`, clamd INSTREAM) returned `CLEAN` for a tiny PDF and `INFECTED` (`Eicar-Test-Signature`) for the EICAR string, generated at runtime, nothing written to the repo or the disk beyond a temp file removed at once. clamav and freshclam healthy, daily DB v28202.
Follow-up: create an open assignment (instructor) or a fresh enrolled student, then rerun the PDF and EICAR-in-zip upload.

### 6 Transcript
`GET /records/my/transcript/csv/` 200, `text/csv`, `attachment; filename="transcript-20261205.csv"` (header row only, 52 bytes). `GET /records/my/transcript/pdf/` 200, `application/pdf`, attachment, starts with `%PDF-`, 30242 bytes. `POST /api/v1/records/transcripts/verify/` with the issued id and SHA-256 (read from the `IssuedTranscript` row, read-only) returned 200 `valid: true`, issuer https://securelearn.online, signing `kid` present, `credits_passed: 0`; a wrong hash returned `valid: false`. Note: `rows` is empty because the demo student has no finalised passing results, so "valid with rows" is only shown for an empty row set.

### 7 Dashboard
SKIPPED. The auditor login (no MFA factor registered) was refused with 400 and the other staff accounts need MFA (WebAuthn on sysadmin and hod_cs).

### 8 MinIO
minio healthy; init reports bucket `securelearn-backups`, mode COMPLIANCE, 30 days. No backup was run.

## Follow-up: frontend DOMPurify 3.5.1 (21:36 UTC)

After PR #3 CI fixed npm audit (dompurify 3.4.18 -> 3.5.1, GHSA-hrxw-jjj6-2g2j), the nginx image was rebuilt (`build nginx`) and recreated with `up -d --no-deps nginx`, then the WAF recreated. Rollback tag: `securelearn-nginx:pre-dompurify`. nginx healthy, public health 200, https://securelearn.online/ now serves bundle `assets/index-Dx2dvJEz.js`, which contains DOMPurify 3.5.1.
