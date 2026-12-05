# Exam-peak load test and Lighthouse, 2026-12-05 (SRS M09-03)

500 virtual users (2 min ramp, 5 min hold, 1 min ramp down), k6 1.8.0, isolated project `securelearn-loadtest`
(`config.settings.demo`), host in `host-spec.txt`. Thresholds from `loadtest/k6/exam-peak.js`, **not changed**.

| Run | Config | API med | API p95 | failed | checks | Thresholds |
|---|---|---|---|---|---|---|
| 1 (`run1-before-harness-fix/`) | as shipped in WP5 | 75.0 ms | 632.6 ms | 28.542 % | 67.997 % | **FAIL**: failure rate, checks (latency passed only because 32,079 of 112,392 requests were refused in nginx within milliseconds) |
| 2 (this directory, `summary.*`, `k6-console.txt`) | default (gunicorn 3 workers x 2 threads), harness limits fixed | **932.8 ms** | **2463.6 ms** | 0.000 % | 100.000 % | PASS checks, failure rate, `page_load_ms` med; **FAIL `med<300` and `p(95)<1000`** |
| 3 (`run3-tuning-8-workers/`) | same, `GUNICORN_WORKERS=8` (not the shipped default) | 130.6 ms | 1085.4 ms | 0.000 % | 100.000 % | PASS med, checks, failure rate, `page_load_ms`; **FAIL `p(95)<1000`** |
| 4 (`run4-tls-8workers/`, see section Run 4 below) | `GUNICORN_WORKERS=8` plus the WP7a internal TLS transport (nginx to gunicorn mTLS, Redis TLS, Postgres TLS), host shared with other work | **659.3 ms** | **2942.8 ms** | 0.018 % | 99.978 % | PASS failure rate, checks, `page_load_ms` med; **FAIL `med<300` and `p(95)<1000`** |

## Reading the numbers

* **Run 1 was a harness problem, not a server problem.** All 500 virtual users share one source address. nginx answered 19,132
  requests `503` (`limit_conn perip 50`) and 12,947 requests to `GET /auth/me/` `429` (`limit_req` zone `auth`, 600 r/min).
  The overlay now raises both for the load-test project only (`deploy/loadtest/rate-limits.loadtest.conf`,
  `deploy/loadtest/nginx.loadtest.conf` generated from the real file by `sed`); production configuration is untouched.
  `run1-before-harness-fix/failure-analysis.txt` has the status histogram.
* **Run 2 is the honest result for the shipped configuration on this host: the latency thresholds are not met** (median
  933 ms against 300 ms, p95 2464 ms against 1000 ms) at roughly 180 requests/s. Zero requests failed and every check passed, so the
  system degrades by queueing, not by erroring. `docker-stats.txt` shows the backend container pinned at about 260 to 300 % CPU
  (three GIL-bound gunicorn workers; Argon2 is not involved because the sessions are pre-minted) and PostgreSQL at about 200 to 250 %.
* **Run 3** shows what the host can do when the backend gets more workers: median 130.6 ms (passes), p95 1085.4 ms (still just
  above 1000 ms), 112,507 requests, backend 500 to 680 % CPU, PostgreSQL 400 to 490 %. It is a sizing hint, not a result for the shipped
  default. A production sizing decision (workers, database CPU, a separate host for the test) belongs to the operator.
* The host also runs the live stack and the Windows desktop, so absolute numbers are pessimistic and noisy; the spec says to record them as measured.
* `page_load_ms` is the time to fetch `/` plus its `/assets/` files in one batch with no rendering (median 2 to 3 ms, local
  loopback, no TLS handshake reuse costs, no browser). It is not a Lighthouse figure.

## Lighthouse (`lighthouse.json`)

Lighthouse 13.7.0 with Chromium 156 (headless, Debian container), mobile profile with simulated throttling, page
`https://localhost:8443/login` (reached through a socat sidecar to the project's nginx): performance 100, accessibility 100,
best practices 92, SEO 82; FCP 0.9 s, LCP 0.9 s, TBT 20 ms, CLS 0, speed index 0.9 s, time to interactive 2.4 s.
Run against the local self-signed certificate, so best-practices items about HTTPS or the certificate are not representative.

## Reproduce

`loadtest/README.md` (command sequence, including the `sed` line that generates `deploy/loadtest/nginx.loadtest.conf`).
Run 3 used an extra Compose file that sets `GUNICORN_WORKERS: "8"` for `backend` only.

## Run 4 (internal TLS, 8 workers)

Same script, stages and thresholds as runs 1 to 3 (`loadtest/k6/exam-peak.js`, not changed). Configuration: the current tree with the WP7a
internal transport active in the `securelearn-loadtest` project (nginx to gunicorn mTLS TLS 1.3, Redis TLS 1.3, Postgres TLS 1.3;
`sh deploy/scripts/check-internal-tls.sh securelearn-loadtest` all PASS before the run) and `GUNICORN_WORKERS=8` set by the overlay.
Fresh database, 500 seeded students, sessions minted 10 s before the run. Files: `run4-tls-8workers/` (`summary.json`, `summary.txt`,
`k6-console.txt`, `docker-stats.txt`). The live stack and other work on the same host (Postgres test runs by other tasks) were running
at the same time, as in runs 1 to 3, so absolute numbers are pessimistic and noisy. Host: `host-spec.txt` (the host has 63.7 GB RAM and
an i7-13620H today; Docker Desktop reports 31.2 GiB).

| Metric | Threshold | Run 4 | Result |
|---|---|---|---|
| API `http_req_duration` median | `< 300 ms` | **659.3 ms** | **FAIL** |
| API p(95) | `< 1000 ms` | **2942.8 ms** (max 5675.5 ms) | **FAIL** |
| `http_req_failed` rate | `< 1 %` | 0.018 % (16 of 86,739) | PASS |
| `checks` rate | `> 99 %` | 99.978 % | PASS |
| `page_load_ms` median | `< 2000 ms` | 4.0 ms (p95 12 ms) | PASS |

86,739 requests (180.0 req/s) and 66,098 iterations. Peak container CPU: backend about 600 %, PostgreSQL about 450 %.

Reading it: run 4 is **worse than run 3** (median 130.6 ms, p95 1085.4 ms, 112,507 requests, 0 failures) and about as slow as run 2 with
3 workers and no internal TLS (932.8 ms, roughly 180 req/s). Eight workers alone no longer meets the latency thresholds once every hop
(nginx to gunicorn, Redis, Postgres) is TLS 1.3 on this shared host. The throughput is the same as run 2 while the backend burns about
600 % CPU, so the extra TLS and mTLS work per request, plus contention with the live stack and parallel test runs, absorbs the
gain. The 16 failed requests (checks 99.978 %) are the first errors seen since run 1, consistent with queueing past k6's timeouts at the
tail (max 5.7 s). The run was not repeated on a quiet host, so how much is TLS and how much is contention is not separated here. The thresholds
are unchanged and the latency thresholds are **not met**; sizing (worker count, database CPU, connection reuse, a dedicated test host) is an operator decision.
Note: the k6 script writes `summary.*` into this directory by date, which overwrote run 2's files; run 2's `summary.json` and `summary.txt`
were restored and run 4's are in `run4-tls-8workers/`. `docker-stats.txt` for run 4 contains interleaved samples from two overlapping sampler loops (a first
aborted launch failed on a Git Bash path conversion before any traffic).
