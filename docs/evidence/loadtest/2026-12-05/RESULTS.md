# Exam-peak load test and Lighthouse, 2026-12-05 (SRS M09-03)

500 virtual users (2 min ramp, 5 min hold, 1 min ramp down), k6 1.8.0, isolated project `securelearn-loadtest`
(`config.settings.demo`), host in `host-spec.txt`. Thresholds from `loadtest/k6/exam-peak.js`, **not changed**.

| Run | Config | API med | API p95 | failed | checks | Thresholds |
|---|---|---|---|---|---|---|
| 1 (`run1-before-harness-fix/`) | as shipped in WP5 | 75.0 ms | 632.6 ms | 28.542 % | 67.997 % | **FAIL**: failure rate, checks (latency passed only because 32,079 of 112,392 requests were refused in nginx within milliseconds) |
| 2 (this directory, `summary.*`, `k6-console.txt`) | default (gunicorn 3 workers x 2 threads), harness limits fixed | **932.8 ms** | **2463.6 ms** | 0.000 % | 100.000 % | PASS checks, failure rate, `page_load_ms` med; **FAIL `med<300` and `p(95)<1000`** |
| 3 (`run3-tuning-8-workers/`) | same, `GUNICORN_WORKERS=8` (not the shipped default) | 130.6 ms | 1085.4 ms | 0.000 % | 100.000 % | PASS med, checks, failure rate, `page_load_ms`; **FAIL `p(95)<1000`** |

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
