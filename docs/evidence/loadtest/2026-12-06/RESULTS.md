# Exam-peak load test re-run, 2026-12-06 (SRS M09-03)

Same script, stages and thresholds as 2026-12-05 (`loadtest/k6/exam-peak.js`, **not changed**): 500 virtual users, 2 min ramp,
5 min hold, 1 min ramp down, k6 1.8.0. Isolated project `securelearn-loadtest` (`config.settings.demo`, own secrets, own
volumes), **not** the live site. Configuration = the current production configuration: `GUNICORN_WORKERS=8`, internal TLS
transport active (nginx to gunicorn mTLS 1.3, Redis TLS 1.3, Postgres TLS verify-full; `check-internal-tls.sh securelearn-loadtest`
all PASS before every run). Fresh database, 500 seeded students and freshly minted sessions for every run. Host: `host-spec.txt`.

| Run | Code | API med | API p90 | API p95 | API max | Requests (rate) | failed | checks | page_load med | Thresholds |
|---|---|---|---|---|---|---|---|---|---|---|
| A `run-a-baseline/` | as shipped (`CONN_MAX_AGE = 0`) | 184.4 ms | 726.6 ms | **942.4 ms** | 4207.8 ms | 112,221 (216.7/s) | 0.000 % | 100.000 % | 3 ms | **all 5 PASS** |
| B `run-b-persistent-db/` | persistent DB connections (`DB_CONN_MAX_AGE=60`) + fixes below | **14.2 ms** | 25.3 ms | **31.5 ms** | 2916.1 ms | 127,020 (244.4/s) | 0.000 % | 100.000 % | 2 ms | **all 5 PASS** |
| C `run-c-repeat/` | same as B, repeated on a fresh database | **14.3 ms** | 24.9 ms | **30.4 ms** | 1507.2 ms | 126,794 (243.4/s) | 0.000 % | 100.000 % | 2 ms | **all 5 PASS** |

Thresholds: API `med < 300 ms`, `p(95) < 1000 ms`, `http_req_failed < 1 %`, `checks > 99 %`, `page_load_ms med < 2000 ms`.

Container CPU (docker stats, 10 s samples over the whole run including ramps; median / max):

| Run | backend | postgres | nginx | redis |
|---|---|---|---|---|
| A | 558 % / 683 % | 448 % / 520 % | 15 % / 37 % | 14 % / 21 % |
| B | 235 % / 388 % | 53 % / 75 % | 11 % / 16 % | 10 % / 15 % |
| C | 235 % / 391 % | 55 % / 75 % | n/a | n/a |

## Reading the numbers

* **Run A: the shipped production configuration passes every threshold on a quiet host**, but only just on p95 (942.4 ms
  against 1000 ms; p90 726.6 ms). The same configuration failed both latency thresholds in run 4 of 2026-12-05 (median 659.3 ms,
  p95 2942.8 ms) while other test suites ran on the host. So run 4's failure was mostly host contention, not the TLS transport,
  and the A result has little headroom: any concurrent load on this host pushes p95 over 1000 ms.
* **The cause of the remaining latency was connection churn to PostgreSQL.** `CONN_MAX_AGE` was 0, so every API request opened
  a new database connection: TCP, a TLS handshake with `verify-full`, SCRAM-SHA-256 authentication, a forked Postgres backend
  process and two log lines (`log_connections`, `log_disconnections`), then closed it. In run A PostgreSQL burned about 450 % CPU
  for about 10 small indexed queries per request, and the backend about 560 %.
* **Runs B and C** keep connections open for up to 60 s (`DB_CONN_MAX_AGE`, `CONN_HEALTH_CHECKS` on). Median latency fell
  from 184 ms to 14 ms and p95 from 942 ms to 31 ms (about 30 times lower). Throughput rose 13 % (k6 sleeps 1 to 3 s per iteration,
  so faster answers mean more iterations). PostgreSQL CPU fell from about 450 % to about 55 % and backend CPU from about 560 %
  to about 235 %. The repeat (C) matches B within 1 ms on median and p95, so the result is stable on this host.
* The `max` values (1.5 to 2.9 s in B and C) are single outliers during the ramp; p99 is not a threshold.
* Zero failed requests and 100 % checks in all three runs.
* `page_load_ms` is the time to fetch `/` plus its `/assets/` files in one batch with no rendering (local loopback, no browser);
  it is not a Lighthouse figure. Lighthouse was not re-run (`../2026-12-05/lighthouse.json` still applies: the SPA did not change).

## Changes measured in B and C (deployed to the live site on 6 December 2026, see "Live site")

1. `backend/config/settings/base.py`: `CONN_MAX_AGE` from `DB_CONN_MAX_AGE` (default 60 s, allowed 0 to 3600, 0 restores
   one connection per request) and `CONN_HEALTH_CHECKS = True`. Connection budget: 8 workers x 2 threads x 2 aliases
   (`default`, `audit`) = at most 32 backend connections plus the Celery worker's, under Postgres' default `max_connections` 100.
2. `backend/apps/core/middleware.py` (`DatabaseUserContextMiddleware`), security consequence of 1: the RLS identity
   `app.current_user_id` is a session-level setting, so on a reused connection a value left by an earlier request could reach
   the next one. The middleware now writes it at the start of **every** request (the user's id, or empty for an anonymous
   request; the anonymous reset only runs on an already open connection) and clears it afterwards. `backend/apps/core/db.py`
   closes the connection on any `django.db.Error` while clearing (before: `DatabaseError` only, which misses `InterfaceError`).
   Test: `apps/core/tests/test_postgres_controls.py::test_middleware_resets_a_stale_rls_guc_for_anonymous_requests` (fails on
   the old middleware: the anonymous probe saw the other user's id; passes now) and `::test_persistent_connections_are_bounded`.
3. `backend/apps/records/services.py` (`build_student_progress`, k6 endpoint `/records/my/progress/`): three grouped queries
   instead of three queries per enrolment (N+1). Test: `apps/records/tests/test_api_records.py::test_my_progress_counts_per_offering_in_constant_queries`
   (values unchanged; 6 queries before, 3 now). This only affects one endpoint in five and does not explain the gain; change 1 does.

Not changed, checked and ruled out as the bottleneck: the other k6 endpoints already use `select_related` (6 to 8 queries
per request, all security checks: user, session registry row, RBAC grants and permissions, then the view); gunicorn worker class
(`gthread`, 8 x 2) and nginx upstream keep-alive (`keepalive 16`, already on); Redis cache and session store (persistent pools
per thread); Argon2 (not on these paths: sessions are pre-minted). No security control was relaxed: the internal TLS transport,
RBAC and RLS checks, session binding and rate limits in production are as before (the load-test overlay's higher nginx and DRF
rate limits are the same as on 2026-12-05).

Test suites with the changes (same commands as CI): SQLite `pytest -q` 1176 passed, 49 skipped; PostgreSQL 16 (throwaway
`postgres:16` container with the CI roles, test image `securelearn-backend:test` with the working tree mounted) 1175 passed,
50 skipped.

## Live site

The persistent-connection change (changes 1 to 3 above) was deployed to production on 6 December 2026 at 15:55:34 UTC. The
backend and worker images were rebuilt and the two services recreated (`up -d --build --no-deps backend worker`, no migration);
the deployed image digest starts `sha256:479718e6`. Before it was deployed the change passed the full test suite and a separate
security code review. Checks after the rollout:

* `CONN_MAX_AGE=60` verified on both database aliases (`default` and `audit`) in the running backend and worker.
* `celery inspect ping` answered from the worker.
* The health endpoint returned 200.

Rollback is `DB_CONN_MAX_AGE=0` in `.env` and a recreate of the same two services. Latency was not measured on the live site
itself (it sits behind Cloudflare rate limits; the load-test project is the measurement), so the figures above describe the
isolated project, not the live site.

## Files

`run-*/summary.json`, `summary.txt` (k6 output), `k6-console.txt`, `docker-stats.txt`, `host-load-before.txt`; B and C also
`host-cpu-total.txt` (whole-host CPU every 10 s). `mint-stderr.txt` is the session-minting log (synthetic users; the session file
itself was deleted after each run).
