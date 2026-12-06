> Note: this file is the Milestone 2 report, kept for history. Its figures (for example the test counts and decisions D1 to D26) describe the project as it was at Milestone 2 and have not been updated. The submitted report is the Word document `SecureLearn_Security_Evaluation_Report.docx`, submitted via Moodle; the current state is in `docs/RTM.md` and `docs/SPEC.md`.

# SecureLearn LMS: Milestone 2 implementation and security report

SecureLearn is a learning management system for a university: courses, content delivery, assignments and quizzes, grading, transcripts and certificates, messaging, and privacy requests. Milestone 1 set out the architecture, roles, data model, security requirements and risk register. This report describes what Milestone 2 built against that design, how it is deployed, how it was tested, and what is still open. The detailed specification and every design decision (D1 to D26) are in `docs/SPEC.md`, and operational runbooks are in `docs/ops/`.

## Scope and status

The system is complete at the feature level and running in production at https://securelearn.online. The backend has 558 passing tests (12 more run only on PostgreSQL and are skipped on SQLite), and the frontend has 63. The code is in a single git repository with an initial commit for Milestone 2 and the later security fixes on top.

## Architecture

The backend is Django 5.2 LTS with Django REST Framework on Python 3.12, served by gunicorn, with a Celery worker for email, exports, similarity checks and scheduled jobs. Data lives in PostgreSQL 16, and Redis 7 holds sessions, cache and the task queue. The frontend is a React 18 and TypeScript single-page app built with Vite and Tailwind.

A production request takes this path:

```
Browser -> Cloudflare (TLS, bot protection, rate limit) -> Cloudflare Tunnel
        -> ModSecurity WAF (OWASP CRS) -> nginx (TLS, headers, CSP, 1 MB cap)
        -> gunicorn / Django -> PostgreSQL 16, Redis 7
```

No port on the host is published to the internet. The tunnel connects outward to Cloudflare, the WAF reaches nginx over an internal network and verifies its certificate against the Cloudflare Origin CA root, and the database and Redis sit on a network with no internet route. Containers run as non-root with read-only file systems, all Linux capabilities dropped and `no-new-privileges` set.

The application connects to PostgreSQL as `lms_app`, a role with data access only. It cannot bypass row-level security and cannot update or delete rows in `audit_logs` or `grade_history`. Schema changes run as a separate `lms_migrate` role in a one-shot container, and read-only roles exist for reporting and for auditors.

The data model has the 31 tables from the Milestone 1 design plus two extensions: grade change requests (appeals and audited changes to published grades) and data subject requests (GDPR rights).

## Authentication and sessions

Passwords are hashed with Argon2id. They must be at least 12 characters, are checked against common and breached password lists (Have I Been Pwned), and are never forced to expire, following NIST SP 800-63B. After three failed logins the user must pass a Cloudflare Turnstile check. In production the server refuses to start without the Turnstile secret, and a token only counts if Cloudflare confirms it and names an expected hostname.

Sessions use an HttpOnly, Secure, SameSite=Strict cookie with the `__Host-` prefix. Every API call also needs a short-lived (10 minute) EdDSA access token that carries no roles and is bound to that session; the browser keeps it in memory only, never in web storage. A rotating refresh token travels in its own HttpOnly `__Host-` cookie that script cannot read, and presenting a used refresh token revokes the whole session family. Every session is recorded server-side and bound to the browser family and network prefix, so a changed browser or network ends it. Users can see and end their own sessions, and logout, password change or reset, MFA change, suspension and erasure kill outstanding tokens immediately through a revocation deny-list. Sessions expire after 15 minutes idle or 8 hours in total, and a new session ID is issued at login and on privilege changes. CSRF protection covers every write, including login.

Staff and administrators must use multi-factor authentication, either TOTP or a passkey (WebAuthn). Until a staff account enrols a factor, its session can only reach the enrolment endpoints.

Adding a factor now requires a single-use code emailed to the account owner, unless the current login already passed MFA (decision D26). Before this change, anyone who learned the password of an account without MFA could log in, enrol their own authenticator, and keep the account, because every later login would then ask for the attacker's factor. The code is 144 bits, valid for 15 minutes, stored only as a hash, and limited to one email a minute and five an hour. The requirement is tied to the login session rather than to whether the account has a factor, which closes a race in which a request queued behind the owner's own enrolment could have slipped through. Users get an email after a login from a new device and after any password or MFA change.

## Authorisation

Access is denied by default. Every permission comes from a scoped role grant (university, faculty, department or a single course offering), and both permission checks and database queries are filtered by scope, so a user cannot read an object just by guessing its ID. Students reach only their own records and the courses they are enrolled in.

Separation of duties is enforced in code and in the database:

- The person who grades a submission cannot approve the grade.
- Nobody can grant themselves a role.
- Nobody can enter, change, approve or publish a grade on their own enrolment, mark their own quiz or record their own attendance.
- A staff member who is also a student in an offering has no staff rights over that offering, whatever their wider role.

Every refused request (403) is written to the audit log exactly once. Creating a second system administrator needs a two-person management command, and the API refuses such grants.

## Data protection

Sensitive columns are encrypted with AES-256-GCM, and keys can be rotated with a management command. Quiz answer keys are write-only for every role and never reach the browser. Rich text is sanitised on the server when it is saved and again with DOMPurify when it is shown, and the frontend lint rules forbid `dangerouslySetInnerHTML`.

PostgreSQL row-level security on submissions, quiz attempts and messages is a second line of defence if application logic has a bug. It does not defend against SQL injection; that is handled by using the ORM for all queries.

A daily retention job anonymises graduates whose last term ended more than six years ago. It holds back anyone who still has a staff role, an open data request or a suspended or locked account. It also stops and raises an error if more than 100 accounts would qualify in one run, or if the data suggests the clock is wrong.

## Audit and monitoring

The audit log is insert-only, enforced by a database trigger, and each row includes a SHA-256 hash of the previous one. Every hour a Celery task signs the head of the chain with an HMAC key and sends it to the SIEM. That means deleting the newest rows, which the hash chain alone cannot show, is detected by comparing against the last signed head. Grade history is insert-only in the same way.

Application logs are JSON in UTC, carry a request ID, and redact secrets. A search of the container and repository logs for passwords, session cookies and authorisation headers found no matches. Logging and alerting configuration for Loki and Wazuh is in `deploy/logging` and `deploy/wazuh`.

## Web and edge hardening

nginx and Django send a strict Content Security Policy, HSTS with preload, `X-Frame-Options: DENY`, `nosniff`, Referrer-Policy, Permissions-Policy, and cross-origin opener and resource policies. Production builds ship no source maps, and the only third-party script is Cloudflare Turnstile, which loads only when the server asks for a CAPTCHA (decision D24). The API accepts JSON only, caps bodies at 1 MB and limits each user to 100 requests a minute.

The Cloudflare zone uses Full (strict) TLS with a minimum of TLS 1.2 and redirects all HTTP to HTTPS. It also has these settings:

- Requests to `/api/v1/auth/` are limited to 10 per 10 seconds per IP. A test of 14 quick requests was blocked with HTTP 429 from about the eighth onward.
- Bot Fight Mode is on.
- DNSSEC is enabled at Cloudflare but still "pending": the registrar shows no warning and the `.online` parent has no DS record yet, so the chain of trust is not active.
- Two-factor authentication is on for the Cloudflare account (security key and TOTP), since 1 December 2026.
- The domain sends and receives no mail, and says so in DNS: SPF `-all`, DMARC `p=reject`, an empty DKIM key and a null MX record.

## Backups

A nightly script dumps the database, encrypts the dump with GPG, signs it and writes a SHA-256 checksum. The restore script refuses any dump that is not signed by a trusted key. A restore drill on 2026-11-29 restored a backup into a scratch database and compared it with the live one: row counts matched, the audit chain verified, and the signed chain head matched. The drill also confirmed that a forged chain head is rejected. The procedure, including recovery from a compromised signing key, is in `docs/ops/backup-restore.md`.

## Testing and scanning

| Check | Result |
|---|---|
| Backend tests (pytest) | 558 passed, 12 skipped (PostgreSQL-only) |
| PostgreSQL test profile | covers row-level security and the database triggers |
| Frontend tests (Vitest), ESLint, production build | 63 passed, lint clean, build succeeds |
| Bandit, Semgrep (community and project rules) | run before and after fixes; reports in `docs/evidence/scans/` |
| pip-audit and npm audit | dependency findings fixed; before and after reports kept |
| Trivy (images and configuration) | before and after reports kept |
| Gitleaks | two false positives in a frontend test file, now allow-listed |
| OWASP ZAP baseline through the WAF | 0 failures, 4 warnings, 64 passes |
| WAF probe on the live site | XSS test request blocked with 403 |

The CI pipeline in `.github/` runs the same scanners. Its actions are pinned to commit SHAs, and each gate fails the build when it finds a problem.

## Threat model

The CORAS risk model is in `docs/coras/`. Two limits apply:

- Row-level security protects against logic bugs but not against SQL injection (D15).
- The password reset and MFA enrolment flows trust the user's mailbox. Someone who controls that mailbox can still reset the password and enrol a factor (D26).

## Open items

- GitHub CI: done. The full pipeline passed on GitHub on 1 December 2026 (https://github.com/soufatarek/SecureLearn/actions/runs/46611844975) after fixing a removed upstream Trivy tag, unpatched PostgreSQL image packages, a critical npm advisory (cross-spawn) and an nginx key permission in the ZAP job. ZAP baseline: 0 failures, 4 warnings. Details: `docs/evidence/2026-12-01-github-ci.md`. The live PostgreSQL container was recreated on the patched image the same day.
- Staff MFA: the system administrator (`sysadmin`) and head of department (`hod_cs`) accounts were recovered with the audited console command `recover_account` on 1 December 2026, enrolled a passkey through the emailed enrolment code (D26) and now sign in with password and passkey. The registrar, auditor and `instructor_math` demo accounts are still suspended (they were suspended at go-live because they had no MFA; that suspension was done from the Django shell, so it has no audit log entry). `instructor_cs` is active with no MFA, because its old `localhost` passkey was reset, and must re-enrol. The TOTP enrolment path has not been tested in a browser.
- Browser test (1 December 2026, Chrome, Windows 11, `docs/evidence/2026-12-01-real-browser-test.md`): Turnstile passed. The widget appeared after three failed logins and the server accepted its token. The first passkey attempt failed: production had no `WEBAUTHN_RP_ID` or `FRONTEND_ORIGIN`, so both fell back to the `localhost` defaults, and password-reset links pointed at localhost too. Fix: both are now set for production, and `prod.py` refuses to start if either is missing, is not a canonical https origin, does not match the other, or is a localhost or IP value. Retest after the fix: passkey PASS for both `hod_cs` and `sysadmin` (enrolment-only session, emailed code, passkey registered, then password and passkey sign-in; for `sysadmin` the Users and System admin pages also load). Screenshots are in `docs/evidence/screenshots/` and the fix is described in `docs/evidence/2026-12-01-live-fix.md`. The retest found two bugs, both fixed:
  - *Audit deadlock (HTTP 504 across the site).* A refused step-up left the request's main transaction holding a lock on the user's row, while the same request's DENIED audit entry, written on the separate audit connection, waited at COMMIT for the deferred actor foreign-key check on that row. The audit connection also held the audit-chain advisory lock, so audited requests across the site queued. Fix: (1) refused or failed audit entries inside a request are buffered and written after the request's transaction ends (they still survive a rollback); (2) audit writes use a 5-second `lock_timeout`, so a conflict fails instead of freezing the site; (3) user-row locks use `SELECT ... FOR NO KEY UPDATE`, which does not conflict with the foreign-key check; (4) the database role has a 60-second idle-in-transaction timeout. Regression tests run on PostgreSQL.
  - *Re-login returned HTTP 409.* Signing in again as the same user hit a duplicate session record because the session key was not rotated. Login now always rotates the session key and closes the old session record.
- Mail relay: set up a production SMTP relay with TLS and an outbound allow-list before real users join. MFA enrolment codes, password resets and security notices all depend on it. The DNS mail records above will need to change at the same time.
- Temporary mail catcher (R19): until a real relay exists, mail on this host goes to a Mailpit catcher (`deploy/compose/mailcatcher.yml`). It uses plain SMTP between containers on the host only, nothing leaves the host, and its UI listens on 127.0.0.1 behind a login. Remove it when the TLS relay is in place.
- Partly deployed: Loki and promtail have run on the live host since 6 December 2026 (a failed login reaches Loki within 10 s; see docs/evidence/2026-12-06-monitoring.md). Vault and Wazuh have configuration and runbooks but are not running, and there is no alerting. PostgreSQL TLS is `prefer` locally and must be `verify-full` in production.

The full list of tracked gaps is in section 13 of `docs/SPEC.md`.
