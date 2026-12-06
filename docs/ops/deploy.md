# Deploy runbook

Scope: bring up, update and roll back the SecureLearn stack on the hardened Ubuntu 24.04 host.
Owner: System Administrator. Admin access is through the WireGuard VPN only.

## 1. Request path and networks

```
Browser -> Cloudflare (WAF, DDoS, TLS) -> Cloudflare Tunnel (cloudflared, outbound only)
        -> waf (ModSecurity v3 + OWASP CRS 4) -> nginx (headers, CSP, rate limits, SPA)
        -> backend (gunicorn/Django) -> postgres 16 (TLS, pgAudit) / redis 7
```

| Network | Type | Members |
|---|---|---|
| `edge` | bridge, fixed subnet 172.31.250.0/24 | nginx, waf (.3), cloudflared (.2) |
| `app` | internal | nginx, backend |
| `data` | internal (no internet route) | backend, worker, migrate, postgres, redis |
| `egress` | bridge | backend, worker (HIBP, Turnstile, SMTP), restricted by `deploy/hardening/egress-allowlist.sh` |
| `logging` | internal | loki, promtail |

All services run non-root with `cap_drop: ALL` and `no-new-privileges`; read-only root filesystems
everywhere except `postgres` (PGDATA/entrypoint) and `waf` (renders its config at start).
No database or Redis port is published.

### Trusted client address (`CF-Connecting-IP`)

nginx honours `CF-Connecting-IP` only when the TCP peer is `172.31.250.2` (cloudflared) or
`172.31.250.3` (waf) (`set_real_ip_from` in `deploy/nginx/nginx.conf`). The WAF believes the header only from
cloudflared (`SET_REAL_IP_FROM`) and overwrites it with the verified address before proxying
(`REAL_IP_PROXY_HEADER`), so a client that reaches the WAF directly cannot use nginx's trust in the WAF. Verified:
a forged header from another `edge` peer, straight to nginx or through the published port, is replaced by the real
peer address. nginx has the fixed address `172.31.250.4` so it can never take cloudflared's `.2`.

If you change the `edge` subnet or the fixed `ipv4_address` values in `docker-compose.yml`, also change
`deploy/nginx/nginx.conf`, the WAF's `SET_REAL_IP_FROM` and rule `10004` in
`deploy/waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`, then recreate the WAF: it resolves nginx at start-up, so
it returns 502 if nginx moves underneath it. In production the nginx and WAF ports are not published at all
(`deploy/compose/prod.yml`).

## 2. First deployment

```sh
git clone <repo> /opt/securelearn && cd /opt/securelearn
sh deploy/scripts/init-secrets.sh          # LOCAL/TEST ONLY: random secrets, dev CA, Turnstile TEST secret
```

`init-secrets.sh` creates every file the Compose `secrets:` block names, including `jwt_signing_key` and
`transcript_signing_key` (two different Ed25519 keys; `prod.py` refuses a transcript key equal to the JWT key) and the
empty `jwt_previous_public_keys` / `transcript_previous_public_keys` rotation bundles. Only the backend mounts the
transcript signing key; `worker` and `migrate` mount the JWT key but not the transcript key (they set
`REQUIRE_TRANSCRIPT_SIGNING_KEY=false`).

Production secrets come from Vault Agent instead (`docs/ops/vault.md`); do not use the generated
`secrets/` directory in production.

```sh
cp .env.example .env     # non-secret overrides: DJANGO_ALLOWED_HOSTS, DJANGO_CSRF_TRUSTED_ORIGINS, ...
# Production also needs TURNSTILE_SITE_KEY and TURNSTILE_EXPECTED_HOSTNAMES in .env (see Turnstile below),
# and WEBAUTHN_RP_ID (public hostname) and FRONTEND_ORIGIN (https://<public hostname>); production settings refuse localhost.
# Changing WEBAUTHN_RP_ID later invalidates passkeys registered under the old RP ID.
docker compose -f docker-compose.yml -f deploy/compose/prod.yml --profile waf --profile edge --profile storage up -d --build
docker compose exec backend python manage.py check --deploy
BOOTSTRAP_PASSWORD='<12+ chars>' docker compose run --rm migrate python manage.py bootstrap_sysadmin --email admin@example.org
```

Start order is enforced by `depends_on`: postgres + redis (healthy) -> `migrate` (schema owner `lms_migrate`,
then `sync_rbac`) -> `pgaudit-grants` (one-shot) and `backend`/`worker` -> nginx -> waf.
`migrate` and `pgaudit-grants` exit with status 0 by design, so do not use `docker compose up --wait`.

## 3. Component notes

### PostgreSQL TLS (`DB_SSLMODE=verify-full`)

* `deploy/scripts/gen-pg-certs.sh` creates a local CA and a server certificate with SAN `DNS:postgres`
  in `secrets/tls/pg/` (called by `init-secrets.sh`). Production: issue from your internal CA / Vault PKI,
  keep the CA key offline, distribute only `ca.crt`.
* `deploy/postgres/entrypoint-tls.sh` copies the key into a postgres-owned tmpfs (mode 0600) at start.
* `deploy/postgres/pg_hba.conf`: `hostssl` + SCRAM only; plain `host` connections are rejected.
* Clients use `DB_SSLMODE=verify-full` and `DB_SSLROOTCERT=/run/secrets/pg_ca_cert`, so both the chain and the
  host name are verified. Rotate the server cert yearly (397-day certs) and restart postgres.
* Check: `docker compose exec postgres sh -c 'PGPASSWORD=$(cat /run/secrets/db_superuser_password) psql "host=postgres user=postgres dbname=securelearn sslmode=verify-full sslrootcert=/run/secrets/pg_ca_cert" -c "select ssl,version from pg_stat_ssl where pid=pg_backend_pid()"'`

### pgAudit

Image `deploy/postgres/Dockerfile` (PostgreSQL 16 + `postgresql-16-pgaudit`). Settings are on the server
command line in `docker-compose.yml`:

* `pgaudit.log = ddl, role`: every DDL statement and privilege/role change.
* `pgaudit.role = pgaudit_auditor` (object auditing): `deploy/postgres/pgaudit-grants.sql` grants that role
  on the sensitive tables (`user_profiles, mfa_factors, sessions, refresh_tokens, password_resets, questions, grades,
  grade_history, audit_logs, data_subject_requests, submissions, submission_files, quiz_attempts, messages,
  user_roles, mfa_recovery_codes, issued_transcripts`), so
  **reads and writes of those tables are logged**. The one-shot service `pgaudit-grants` re-applies it after each
  migration run (idempotent; tables that do not exist yet are skipped).
* `pgaudit.log_parameter = off`: bound values (personal data) are never written to the log.
* Log lines (`AUDIT: SESSION|OBJECT,...`) go to the container log and on to Loki/Wazuh (`docs/ops/logging-siem.md`).

Existing data volumes created with the old Alpine image must be recreated (`docker compose down -v` on a
test host) or restored from backup into the new image: the Debian image uses a different `postgres` uid.

### ModSecurity + OWASP CRS 4 (profile `waf`)

`owasp/modsecurity-crs:4.30.0-nginx-alpine-...` as reverse proxy in front of nginx, engine `On`, paranoia level 1,
anomaly threshold 5 (inbound). Tuning: set `MODSEC_RULE_ENGINE=DetectionOnly` and `CRS_PARANOIA=2` in `.env`,
review the JSON audit log, add exclusions, then switch back to `On`. Verified locally: `<script>` and
SQL-injection probes get HTTP 403. `ALLOWED_METHODS` permits exactly `GET HEAD POST OPTIONS PUT PATCH DELETE`,
because the SPA writes with PUT, PATCH and DELETE.

Exclusions live in `deploy/waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`; keep each one limited by rule or tag,
target and path:

* `10001`: password, token and one-time-code fields under `/api/v1/auth/` are not inspected, and neither is the raw request body (`REQUEST_BODY`) there, which would otherwise echo the same values.
* `10002`: the `__Host-sl_session` and `__Host-sl_csrf` cookies, and the raw `Cookie` request header that contains them, are not inspected.
* `10003`: rule 942190 is lifted for `answer_html` on `PUT .../submission/` only, so an answer can discuss
  "union select". Other SQL-injection and XSS rules still apply, so an answer that quotes a working payload, such
  as `' OR 1=1 --`, `<script>...</script>` or `../../etc/passwd`, is still refused with HTTP 403.
* `10004`: adds `cf_connecting_ip=<address>` to scored requests from cloudflared. ModSecurity's own `client_ip`
  remains the TCP peer, so use this value to identify the client.
* `10005`, `10006`: `multipart/form-data` (Content-Type compared lower-cased) is refused with HTTP 415 everywhere except a
  POST to the coursework upload route (`/api/v1/assessment/assignments/<id>/files/`). `MODSEC_REQ_BODY_LIMIT` is 11 MiB so that route can carry a
  10 MiB file, while `MODSEC_REQ_BODY_NOFILES_LIMIT` keeps every non-file body at 1 MiB. Before shipping, test a PDF, a DOCX
  and a ZIP upload through `--profile waf`; if a CRS rule gives a false positive, add a narrow exclusion (rule id plus
  that path) and never disable the `MULTIPART_STRICT_ERROR` checks.

### Coursework uploads and ClamAV (WP2)

* Files are stored in the `uploads` volume (`/var/lib/securelearn/uploads`, mode 0700, owner uid 10001), mounted in
  `backend` and `worker` only. nginx never serves them: downloads go through the authorised API endpoint.
* ClamAV is two services. `clamav` (clamd, pinned image tag) needs about 1.5 to 3 GB RAM and sits on the internal `scan`
  network with the worker only: it has no internet route. `freshclam` downloads signatures into the shared `clamav_db`
  volume from its own outbound network `clamav_updates` (`database.clamav.net:443`, see the egress allow-list; pass both
  subnets in `EGRESS_SUBNET`). The first start downloads signatures (minutes). Until clamd is healthy, uploads stay
  `PENDING` and cannot be downloaded (fail closed); the worker retries with backoff and a beat task re-queues stragglers
  every 10 minutes (`assessment.rescan_pending`). After an outage run `python manage.py rescan_pending_uploads`, which
  also moves orphaned files (stored but never recorded, older than 1 hour) to `orphans/` (read-only, never deleted).
* Folders in the volume: `files/` (PENDING), `clean/` (moved there only by the scan worker; the only folder downloads
  read), `quarantine/` (INFECTED), `orphans/`, `tmp/`. Do not move files between them by hand.
* Watch the worker log and SIEM for `upload.malware`; infected files move to `quarantine/` (read-only) and are never served.
  Alert on `upload.clean_without_file`: a row says CLEAN but the worker never promoted the file (status changed outside
  the scanner, or the file was removed). The download refuses it.
* Non-prod only: `EICAR` test files are detected by clamd. Create them inside a container, because Windows Defender
  quarantines the file on the host.

**What the audit log contains.** Parts `AHZ` omit request and response headers and bodies, but part `H` records
`Matched Data` for each rule that fires, including a fragment of the inspected value. That is why rules `10001` and
`10002` exist. Other inspected input, such as submission text, forum posts and query strings, can appear there when
it triggers a rule, so treat the WAF log as sensitive. The WAF access log also records the full request line,
including the query string.

Production overlay sets `PROXY_SSL_VERIFY=on`; mount the Origin CA and set
`PROXY_SSL_CA_CERT_FILE`.

### Demo deployment status

The live site (securelearn.online) is a coursework demo, not a production service: every user on it has an e-mail ending
`@demo.securelearn.invalid` and no real person's data is held. That is exactly what lets the demo tools run there. The
guard (`apps/core/demo_guard.py`) refuses the moment a user with any other e-mail exists, so the first real registration
switches the demo tooling off permanently, and `config.settings.demo` also refuses any public `ALLOWED_HOSTS` or
`CSRF_TRUSTED_ORIGINS`. Any `SERVICE:demo-seed` audit row after the recorded seeding date is a Critical SIEM event
(`docs/ops/logging-siem.md`). The live stack's `.env` carries the public hostname, so seeding it needs the local values
pinned explicitly; do not do that on a deployment that real users will use.

### Load test and demo tooling (local only)

`deploy/compose/loadtest.yml` is a separate Compose project (`securelearn-loadtest`: own containers, networks with
their own subnets 172.31.240 to 246, volumes, image tags and host port 127.0.0.1:9443) that runs on the same host
beside the live stack without touching it. Its secrets come only from `./secrets-loadtest`
(`sh deploy/scripts/init-secrets.sh secrets-loadtest`; git- and docker-ignored), never the live `./secrets`, and the
profiled services (waf, cloudflared, mailpit, vault-agent, loki, promtail, test) are disabled in it, so no `--profile` flag
can attach it to the live tunnel. It runs under `config.settings.demo` with higher nginx and DRF rate limits
and adds the `k6` service (profile `loadtest`). `config.settings.demo` is production settings plus demo tooling and refuses to
load unless `FRONTEND_ORIGIN` is `localhost` or `127.0.0.1`; `seed_demo`, `seed_loadtest` and `mint_loadtest_sessions`
check the same. Never combine this overlay with `deploy/compose/prod.yml` or point it at the live site; never run `down -v` without `-p securelearn-loadtest`.
Procedure: `loadtest/README.md`.

### Cloudflare Tunnel (profile `edge`)

1. Create the tunnel in Cloudflare Zero Trust; public hostname -> service `https://waf:8443`.
2. Put the tunnel token in `secrets/cloudflared_token` (production: rendered by Vault Agent). The container reads
   it from `TUNNEL_TOKEN_FILE`; the token never appears in the environment, compose file or image.
3. `docker compose --profile edge up -d cloudflared`. No inbound router port is needed; the router firewall and UFW
   deny all inbound traffic.
4. In Cloudflare: WAF managed rules on, rate limit `/api/v1/auth/*`, SSL mode Full (strict) with the Origin CA
   certificate in `secrets/tls/origin.{crt,key}`, Authenticated Origin Pulls if the origin is ever exposed.

### Cloudflare Turnstile (CAPTCHA after 3 failed logins)

* Server: the backend reads the **secret** from `/run/secrets/turnstile_secret_key` (Docker secret; production
  settings refuse to start without it). `init-secrets.sh` creates it with Cloudflare's documented *always-pass* TEST
  secret `1x0000000000000000000000000000000AA`. That value accepts every token: **local use only**. Production:
  the real secret is stored in Vault (`secret/securelearn/turnstile`) and rendered by Vault Agent.
* Browser: the **site key** is public. `TURNSTILE_SITE_KEY` (default: the always-pass test key
  `1x00000000000000000000AA`) is passed to the backend and to nginx. nginx renders it at container start from
  `deploy/nginx/templates/config-json.conf.template` and serves `GET /turnstile-site-key` ->
  `{"turnstile_site_key":"..."}` (no inline script, `no-cache`, same security headers). Set the real key in `.env`.
* Verification: a token counts only if siteverify returns `success: true` and a `hostname` listed in
  `TURNSTILE_EXPECTED_HOSTNAMES` (comma-separated); anything else is rejected. Production settings refuse to start
  without the list while CAPTCHA is enabled. The local stack defaults to `example.com`, the hostname Cloudflare's
  test secret reports. `deploy/compose/prod.yml` has no defaults: `docker compose` stops unless
  `TURNSTILE_SITE_KEY` and `TURNSTILE_EXPECTED_HOSTNAMES` (the public LMS hostname) are set, so the test secret
  fails verification. Never list `example.com` in production; `manage.py check --deploy` warns about it
  (`securelearn.W002`). The log event `turnstile.hostname_mismatch` means the list or the widget's hostnames are wrong.
* Production settings also refuse to start with Cloudflare's test secrets (`1x`, `2x`, `3x` ... `AA`), `example.com`,
  or a hostname that is not bare (no scheme, port, path or wildcard). `TURNSTILE_ALLOW_TEST_CONFIG=true` lifts this
  for the local stack only and logs `config.turnstile_test_config` at every start; `deploy/compose/prod.yml` forces
  it to `false`.
* CSP (`deploy/nginx/spa-csp.conf`) allows `https://challenges.cloudflare.com` in `script-src` and `frame-src`
  only; `connect-src`, `img-src` and everything else stay `'self'`.
* Third-party script exception (`docs/SPEC.md` D24): Turnstile's `api.js` is the only third-party script. It loads
  only after the server demands a CAPTCHA. Accepted risk: it runs in the page that holds the password field, stays
  loaded until a full page reload, and cannot use SRI. Cloudflare already carries production traffic, so this adds
  no new trusted party, and the server still decides whether a token is valid.

### Security contact

`deploy/nginx/security.txt` is baked into the image at `/.well-known/security.txt` (RFC 9116). Renew its `Expires`
date every year (review item in `docs/ops/access-review.md`).

### Temporary mail catcher (Mailpit, risk R19)

While `deploy/compose/mailcatcher.yml` is active, add it to every compose command, otherwise `backend` and `worker`
are recreated without it and mail stops being caught:

```sh
docker compose -f docker-compose.yml -f deploy/compose/prod.yml -f deploy/compose/mailcatcher.yml   --profile waf --profile edge --profile storage --profile mail up -d
```

To remove it once a TLS relay is configured: set the real `EMAIL_*` settings, recreate `backend` and `worker`
without the overlay (the same command without `-f deploy/compose/mailcatcher.yml`), then stop and remove the
`mailpit` container (`docker compose --profile mail stop mailpit`, then `docker compose --profile mail rm mailpit`).

## 4. Updates and rollback

1. CI must be green (`CI gate`). Dependabot PRs follow the same path.
2. Take an out-of-cycle backup: `deploy/backup/pg-dump-nightly.sh`.
3. `git pull && docker compose -f docker-compose.yml -f deploy/compose/prod.yml --profile waf --profile edge --profile storage up -d --build`.
4. Smoke test: `/api/v1/health/`, login as a test user, `manage.py check --deploy`, `manage.py verify_audit_chain`.
5. Rollback: check out the previous tag and re-run step 3. Migrations are forward-only: if a migration must be undone,
   restore the pre-deploy backup (`docs/ops/backup-restore.md`) rather than hand-editing the schema.
6. Monthly: patch window (OS updates, image rebuilds with `--pull`, Trivy results reviewed).

## 5. CI/CD

`.github/workflows/ci.yml` runs on every PR: backend tests on PostgreSQL 16 and SQLite, frontend lint/test/build,
Bandit, Semgrep (project rules in `.github/semgrep/securelearn.yml` ban raw SQL, `.raw()`, `.extra()`, `cursor`
outside `apps/core`/migrations, `mark_safe`, `dangerouslySetInnerHTML`, web storage), pip-audit, `npm audit
--audit-level=high`, Gitleaks, Trivy (three images + IaC), OWASP ZAP baseline against the compose stack. The job
`CI gate` aggregates all of them: mark it as the **required status check** in branch protection (also require a
review and linear history, and disable force pushes).

Database connections are persistent: `DB_CONN_MAX_AGE` (seconds, default 60, allowed 0 to 3600; 0 means one connection per
request) with `CONN_HEALTH_CHECKS` on. Each gunicorn thread keeps at most one connection per alias (`default`, `audit`), so
8 workers x 2 threads use up to 32 Postgres connections plus the worker's; keep `max_connections` (default 100) above that.
The RLS user (`app.current_user_id`) is session-scoped, so `DatabaseUserContextMiddleware` sets it, or clears it for anonymous
requests, at the start of every request and clears it afterwards (test `test_middleware_resets_a_stale_rls_guc_for_anonymous_requests`).
Measured effect: `docs/evidence/loadtest/2026-12-06/RESULTS.md`.

The connection budget assumes `GUNICORN_THREADS=2` (8 workers x 2 threads x 2 aliases + the Celery worker is about 40 of the
default `max_connections` 100); raise `max_connections` if you raise the thread count. Django checks connection age only at
request start and finish, so an idle thread keeps its connection until the gunicorn worker is recycled (`max_requests=2000`);
`DB_CONN_MAX_AGE` is not a hard lifetime. If the app is ever served via ASGI, set `DB_CONN_MAX_AGE=0` (persistent connections
are not safe there).

Persistent connections keep the credentials and role settings they authenticated with. After rotating the `lms_app` password,
or in an incident running `ALTER ROLE lms_app NOLOGIN` or `ALTER ROLE lms_app SET ...`, restart the backend and worker
containers (or run `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'lms_app';`), otherwise existing
sessions continue with the old password and settings.

Database: the `lms_app` role has `idle_in_transaction_session_timeout = 60s` (set in `deploy/postgres/init/01-roles.sh`; on an existing volume run `ALTER ROLE lms_app SET idle_in_transaction_session_timeout = '60s';` once) so a stalled request cannot hold row locks indefinitely.
