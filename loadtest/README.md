# Exam-peak load test (SRS M09-03)

500 virtual users with real sessions: ramp to 500 over 2 minutes, hold 5 minutes, ramp down 1 minute. Thresholds (not
loosened): API `med < 300 ms`, `p(95) < 1000 ms`, failures `< 1 %`, `page_load_ms` median `< 2000 ms`, checks `> 99 %`.

**Local only, and a separate Compose project.** `deploy/compose/loadtest.yml` names the project `securelearn-loadtest`,
so it can run on the same machine as the live stack (securelearn.online) **without touching it**:

| | Live project `securelearn` | Load-test project `securelearn-loadtest` |
|---|---|---|
| Containers, volumes (`pgdata`, `redis`, `uploads`) | `securelearn_*` | `securelearn-loadtest_*` (never shared) |
| Network subnets | 172.31.250.0/24, 172.31.251.0/24, 172.31.252.0/24, Docker defaults | 172.31.240.0/24 to 172.31.246.0/24 |
| Image tags | `securelearn-backend:local`, `-nginx:local`, `-postgres:local` | `securelearn-loadtest-backend:local`, `-nginx:local`, `-postgres:local` |
| Host ports | 8080, 8443 (and waf/tunnel) | `127.0.0.1:9443` only; no ClamAV |
| Profiled services | waf, cloudflared, mailpit, vault-agent, loki, promtail, test | none: moved to a profile nobody enables, so `--profile edge` and the rest add nothing (the live tunnel token can never start a second connector) |
| Secrets | `./secrets` | `./secrets-loadtest` (own DB passwords, Django key, field keys, JWT and transcript signing keys, self-signed TLS) |
| Settings | `config.settings.prod` | `config.settings.demo` (refuses non-local hosts and any real user) |

Nothing but the source tree is shared: every Compose secret and the nginx TLS pair come from `./secrets-loadtest`
(git- and docker-ignored), so the demo accounts never sit on the live signing keys. Every origin and host variable is pinned in the overlay, so the live
`.env` (public hostname) is not inherited. Never add `-f deploy/compose/prod.yml`, never run plain `docker compose up`
here, and never run `down -v` without `-p securelearn-loadtest`. Check before starting (the names, subnets and volumes
must all differ from the live project):

```sh
docker compose -f docker-compose.yml config | grep -E '^name:|subnet:'
docker compose -f docker-compose.yml -f deploy/compose/loadtest.yml config | grep -E '^name:|subnet:|published:'
# no ./secrets/ path may appear, and the profiled services must stay absent:
docker compose -f docker-compose.yml -f deploy/compose/loadtest.yml config | grep -E '(file|source): ' | grep -E '[/\]secrets[/\]'   # must print nothing
docker compose -f docker-compose.yml -f deploy/compose/loadtest.yml --profile edge --profile waf --profile mail config --services
```

## Internal TLS and gunicorn workers (WP7a)

The overlay runs the same internal transport as production (D42): nginx to gunicorn over mTLS (TLS 1.3), Redis over TLS 1.3. The
certificates come from `sh deploy/scripts/init-secrets.sh secrets-loadtest` (it calls `gen-internal-certs.sh`; the load-test project
has its own internal CA under `secrets-loadtest/tls/internal/`). Check the hops with
`sh deploy/scripts/check-internal-tls.sh securelearn-loadtest`. The overlay also sets `GUNICORN_WORKERS=8` for `backend`
(`docs/evidence/loadtest/2026-12-05/RESULTS.md`, run 3: median 130.6 ms against 932.8 ms with the default 3; run 4 with the internal TLS transport active: median 659.3 ms, p95 2942.8 ms).

## Host sizing

500 users need: 8 GB RAM free on top of the live stack (the load-test project starts no ClamAV), 4 or more CPU cores, SSD
storage. The k6 container needs about 1 GB and 2 cores. The test will slow the live site down if they share a machine: run it
at a quiet time. Record the host spec next to the results; if the host cannot meet `med < 300 ms`, report the real
numbers and the spec, do not change the thresholds.

## Command sequence (Git Bash, from the repository root)

```sh
sh deploy/scripts/init-secrets.sh secrets-loadtest     # once: the load-test project's OWN secrets (never ./secrets)
# nginx.conf copy with the per-address connection limit raised (500 users share one address); git-ignored, regenerate each time
sed 's/limit_conn perip 50;/limit_conn perip 5000;/' deploy/nginx/nginx.conf > deploy/loadtest/nginx.loadtest.conf
export DEMO_PASSWORD="$(openssl rand -base64 18)"      # synthetic accounts only; not needed again after the run
LT="docker compose -p securelearn-loadtest -f docker-compose.yml -f deploy/compose/loadtest.yml"
$LT build migrate nginx                                 # backend and worker have no build: they reuse the image `migrate` builds
$LT up -d nginx backend worker                          # migrate runs first (own empty database)
# demo data, then the 500 students, then their sessions (the output file holds live credentials of synthetic users)
$LT run --rm -e DEMO_PASSWORD migrate python manage.py seed_demo --allow-non-debug
$LT run --rm migrate python manage.py seed_loadtest --students 500
mkdir -p loadtest/out
$LT run --rm -T migrate python manage.py mint_loadtest_sessions --count 500 --ip 172.31.240.10   --user-agent "SecureLearn-k6/1.0" > loadtest/out/sessions.json
$LT --profile loadtest run --rm k6 run /scripts/k6/exam-peak.js
rm loadtest/out/sessions.json
$LT down -v                                             # removes ONLY the securelearn-loadtest containers, networks, volumes
```

Run the k6 step within about 10 minutes of minting: the sessions use the normal 15-minute idle timeout (they slide while
in use). Results are written to `docs/evidence/loadtest/<date>/summary.json` and `summary.txt` (the `docs/evidence/loadtest`
folder is mounted at `/out`); the summary is also printed. The stack is reachable from a browser at
`https://localhost:9443` only for looking around (its origin settings say `localhost:8443`, so sign-in from a browser on
9443 is refused by design).

## How it works

* `mint_loadtest_sessions` writes a Django cache session, a session-registry row bound to the k6 container address and
  User-Agent (so device binding sees no drift) and a generation-0 refresh token per student. No access token exists
  yet: each virtual user sets its two cookies, fetches `/api/v1/csrf/`, and calls `POST /api/v1/auth/refresh/` once.
* Requests go to `https://nginx:8443` with `Host: localhost:8443` and `Origin: https://localhost:8443`, which Django
  already allows, so no allowed-host change is needed.
* `deploy/loadtest/rate-limits.loadtest.conf` replaces nginx's zone file (same names; `api 2000r/s`, `auth 12000r/m`: every
  virtual user polls `/auth/me/`, which sits under the auth zone) and `deploy/loadtest/nginx.loadtest.conf` raises
  `limit_conn perip` from 50 to 5000, because all virtual users share one address (the first run on 2026-12-05 failed its
  failure-rate and checks thresholds purely on these two limits: 503 from `perip` and 429 on `/auth/me/`, see
  `docs/evidence/loadtest/2026-12-05/run1-before-harness-fix/`); `DEMO_THROTTLE_ANON=2000/min` and `DEMO_THROTTLE_USER=1000/min` do the same for
  DRF (`GET /csrf/` is anonymous: 30/min per address in production). Every other control stays on.
* `page_load_ms` approximates a page load: the time to fetch `/` plus its `/assets/` scripts and styles in one batch,
  with no browser rendering. It runs in 10 % of iterations. Take the real figure with Lighthouse:

## Lighthouse (one run, `/login`)

Chrome DevTools, Lighthouse tab, mobile or desktop, with the stack running: open `https://localhost:9443/login` (load-test project) or `https://localhost:8443/login` (local stack),
generate the report, and save its JSON as `docs/evidence/loadtest/<date>/lighthouse.json` (menu: Save as JSON).

## Evidence status

Recorded on 2026-12-05 in `docs/evidence/loadtest/2026-12-05/` (`RESULTS.md` explains it): with the shipped configuration (gunicorn
3 workers x 2 threads) on the development host the failure-rate, checks and `page_load_ms` thresholds pass and the **API latency
thresholds fail** (median 932.8 ms, p95 2463.6 ms; thresholds unchanged). A supplementary run with 8 gunicorn workers gave
median 130.6 ms and p95 1085.4 ms (run 3). Run 4 (8 workers with the internal TLS transport active, host shared with other work) gave median 659.3 ms and p95 2942.8 ms, 0.018 % failed requests and 99.978 % checks: the failure-rate, checks and `page_load_ms` thresholds pass and both latency thresholds fail, so the eight-worker result of run 3 is not robust on this host. Host specification: `host-spec.txt` there. Lighthouse on `/login`: `lighthouse.json`.

Re-run on 2026-12-06 in `docs/evidence/loadtest/2026-12-06/` (`RESULTS.md`), same script and thresholds, current production
configuration (8 workers, internal TLS), quiet host: run A with the shipped code passed all five thresholds (median 184.4 ms,
p95 942.4 ms); runs B and C with persistent database connections (`DB_CONN_MAX_AGE=60`) passed with median 14.2 / 14.3 ms and
p95 31.5 / 30.4 ms, 0 failed requests. Run 4's failure on 2026-12-05 was mostly host contention plus a new database connection
(TLS + SCRAM) for every request.
