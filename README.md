# SecureLearn LMS

A secure university learning management system built for the KH6000CMD security coursework. Django REST API
(session cookie + EdDSA access token, rotating refresh cookie, RBAC with scoped grants, hash-chained audit log),
React single-page app, PostgreSQL 16 with row-level security and pgAudit, Redis, a Celery worker, ClamAV for coursework
uploads, nginx and an optional ModSecurity WAF. Everything runs in Docker on one machine.

> **Warning.** The demo tooling (`seed_demo`, `seed_loadtest`, `mint_loadtest_sessions`, `config.settings.demo`) creates
> accounts with a known password and pre-enrolled MFA secrets. It refuses to run unless the public origin is
> `localhost` or `127.0.0.1`. Never use it, or the load-test overlay, on a real deployment.

## Prerequisites

Docker Desktop (Compose v2, about 8 GB RAM free: ClamAV takes 1.5 to 3 GB), Git Bash (or any POSIX shell),
Node 22, Python 3.12+ (only for running the tests outside Docker).

## Quick start (fresh clone)

```sh
git clone <repository-url> securelearn && cd securelearn
sh deploy/scripts/init-secrets.sh                 # generates ./secrets (git-ignored): DB passwords, keys, local TLS
docker compose up -d --build                      # https://localhost:8443 (self-signed certificate: accept the warning)
```

The first start downloads ClamAV signatures (a few minutes). The site works meanwhile; uploads stay `PENDING` until
ClamAV is healthy. Check `curl -k https://localhost:8443/api/v1/health/`.

Seed the demo data. Generate a random password (24 characters, passes the policy) and a random seed for the staff
TOTP secrets, and keep the password: it is the login for every demo account.

```sh
export DEMO_PASSWORD="$(openssl rand -base64 18)" DEMO_TOTP_SEED="$(openssl rand -hex 16)"
echo "$DEMO_PASSWORD"
docker compose run --rm -e DJANGO_SETTINGS_MODULE=config.settings.demo -e DEMO_PASSWORD -e DEMO_TOTP_SEED migrate \
  python manage.py seed_demo --allow-non-debug --totp
```

The command is repeatable (same accounts, same TOTP secrets for the same seed). It prints one line per staff account:
e-mail, TOTP secret and an `otpauth://` URI. Open `https://localhost:8443` and sign in.

## Demo accounts

All accounts use `DEMO_PASSWORD`.

| E-mail (domain `demo.securelearn.invalid`) | Role |
|---|---|
| `sysadmin@`, `registrar@`, `auditor@` | SYSADMIN, REGISTRAR, AUDITOR (university scope) |
| `hod_cs@` | Head of Department (Computer Science) |
| `instructor_cs@`, `instructor_math@` | Instructor (one course offering each) |
| `student@` (CS101 and MA101), `student_other@` (MA101), `student_third@` (CS101) | Student |
| `dast_lockout@` | Student used only by the brute-force security test |

**Staff MFA in demo mode.** Staff accounts must have a second factor. With `--totp` the seed pre-enrols a TOTP factor
for each of them, so sign in with the password, then enter the 6-digit code. Add the printed secret to an authenticator
app (or scan the URI), or compute a code: `python -c "import pyotp; print(pyotp.TOTP('<secret>').now())"`. Without
`--totp` a staff user must enrol by e-mail code (`docker compose --profile mail up -d` runs a local Mailpit at
`http://localhost:8025`). Students need no second factor.

## Tests

```sh
# Backend, SQLite (PostgreSQL-only controls are skipped)
cd backend && .venv/Scripts/python -m pip install -r requirements-dev.txt && .venv/Scripts/python -m pytest -q
# (first time: py -m venv .venv  in backend/, on Windows; python3 -m venv .venv elsewhere)

# Backend, PostgreSQL 16 (row-level security, audit triggers)
docker compose --profile test build test && docker compose --profile test run --rm test

# Frontend
cd frontend && npm ci && npm run lint && npm test && npm run build
```

## Where to look

| Path | Contents |
|---|---|
| `docs/SPEC.md` | Implementation specification, decisions D1 to D45, API reference |
| `docs/RTM.md` | Requirements traceability matrix: every SRS feature mapped to its control, tests, evidence, deviations and register risks |
| `docs/SRS_CONFORMANCE_SPEC.md` | Work packages that close the gaps to the SRS |
| `docs/api/` | `openapi.yaml`, Postman collections and how to run them |
| `loadtest/` | k6 exam-peak load test (500 users), a separate Compose project that runs beside any other stack |
| `security-tests/` | DAST scripts: pytest black-box suite and the authenticated ZAP scan (`run_dast.sh`) |
| `docs/ops/` | Deployment, secrets and key rotation, backups (AES-256), logging, hardening, incident response |
| `docs/evidence/` | Test and drill evidence |

## Stopping and cleaning up

`docker compose down` stops the stack and keeps the data; `docker compose down -v` also deletes the database, uploads
and ClamAV volumes.
