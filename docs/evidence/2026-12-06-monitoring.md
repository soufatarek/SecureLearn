# Monitoring on the live stack: Loki + promtail started, Wazuh not (2026-12-06)

Scope: risks R10 (undetected breach), R11 (misconfiguration) and R22 (Vault/Wazuh/Loki not running); SRS M10-03.
Host: the Windows 11 laptop that runs securelearn.online in Docker Desktop (WSL2 VM: 16 CPUs, 31.2 GiB). Client IP
addresses in log lines below are redacted to `<client-ip>` (the operator's own address).

## Result

| Item | Result |
|---|---|
| Loki 3.6.11 + promtail 3.6.11 (profile `logging`, existing `deploy/logging/*.yml`, unchanged) | **RUNNING** on the live project since 13:42 UTC |
| A failed login on https://securelearn.online appears in Loki | **PASS** (within 10 s, labels `outcome=DENIED`, `level=INFO`) |
| WAF (ModSecurity) audit record, nginx access log, pgAudit lines, Celery and ClamAV logs in Loki | **PASS** |
| Alert expression for the ">= 10 `auth.login` DENIED per IP in 10 minutes" rule evaluates in Loki | **PASS** (on demand; no ruler or alert routing, see Gaps) |
| Live site during and after the change | public health 200 after every step; all services healthy; `check-internal-tls.sh securelearn` all PASS |
| Wazuh | **NOT RUNNING**: not feasible with the configuration in the repository (reasons below) |

## Feasibility (before starting, 13:42 UTC)

* Host: 63.7 GB RAM, 31.7 GB free; CPU load 4 to 20 %. Docker VM 31.2 GiB; the live stack used about 2.3 GiB (clamav 944 MiB,
  backend 727 MiB, worker 220 MiB, others below 100 MiB each), CPU below 3 % per container.
* Loki + promtail after start: 72 MiB and 21 MiB, below 1 % CPU. Feasible with a wide margin.
* **Finding: the existing promtail configuration could not see the application logs on this host.** Docker Desktop's
  default log driver here is `local` (`docker info` LoggingDriver), so backend, worker, nginx, waf and postgres wrote binary
  `local-logs/container.log` files. promtail reads `/var/lib/docker/containers/*/*-json.log` (no Docker socket, by design), so
  only clamav and freshclam (which pin `json-file` in `docker-compose.yml`) were visible. On a stock Ubuntu Docker host the default
  is `json-file`, which is what `deploy/logging/promtail.yml` assumed.
* Fix: `deploy/compose/prod.yml` now pins `logging: json-file` (10 MB x 3 files, the same rotation as ClamAV) for postgres,
  backend, worker, nginx and waf. Changing a log driver needs the container to be recreated.

## Timeline (UTC) and commands

Every command used the live file set `docker compose -f docker-compose.yml -f deploy/compose/prod.yml -f deploy/compose/mailcatcher.yml
--profile waf --profile edge --profile storage --profile mail --profile logging` (written `$LIVE` below), always with
`--no-deps --no-build`, so no image was rebuilt and no other service was touched. A `--dry-run` first confirmed that the
running containers matched the repository's compose configuration (nothing to recreate before the change).

| Time | Step | Check afterwards |
|---|---|---|
| 13:42:38 | baseline | public `GET /api/v1/health/` 200 (x3, 0.37 to 0.40 s) |
| 13:42:54 | `$LIVE up -d --no-deps --no-build loki promtail` | Loki ready; streams only from clamav and freshclam (plus rejected entries from an exited months-old `hello-world` container, older than Loki's 7-day window: harmless) |
| 13:43:39 | **negative control**: one failed login for the non-existent `monitoring-probe-1@demo.securelearn.invalid` | event in `docker logs securelearn-backend-1` but **not** in Loki (`result: []`) |
| 13:44:02 to 13:44:10 | `$LIVE up -d --no-deps --no-build backend worker` (same image `sha256:9165103a...`) | backend healthy after 8 s, driver `json-file`; health 200 (x3); `EMAIL_HOST=mailpit` and `GUNICORN_WORKERS=8` unchanged |
| 13:44:20 | **positive test**: failed login for `monitoring-probe-2@demo.securelearn.invalid` | in Loki within 10 s (below) |
| 13:44:53 to 13:44:57 | `$LIVE up -d --no-deps --no-build nginx` | nginx healthy after 4 s; health 200 (x3), `/` 200 |
| 13:45:06 to 13:45:41 | `$LIVE up -d --no-deps --no-build waf` | waf healthy; health 200 (x3); SQL-injection probe `?id=1' OR 1=1--` answered 403 by ModSecurity (rules 942100, 949110) |
| 13:46:15 to 13:46:23 | `$LIVE up -d --no-deps --no-build postgres` (same image `sha256:2956f115...`, same volumes `securelearn_pgdata`, `securelearn_wal_archive`; fast shutdown, no migration) | healthy after 8 s, "database system is ready to accept connections", no FATAL/PANIC |
| 13:46:33 | DB-backed checks | failed login 400 (the database path works), `celery inspect ping` 1 node online, `manage.py verify_audit_chain` "Audit chain OK (129 rows)" |
| 13:47:27 | final | all 13 containers up and healthy (worker, loki, promtail have no healthcheck), `check-internal-tls.sh securelearn` all PASS, health 200 (x3) |

Public health was polled after each step, not continuously: a few seconds of 502 on API calls during each recreate
(backend 8 s, nginx 4 s, postgres 8 s) cannot be excluded. The health endpoint does not touch the database, so the DB-backed
checks at 13:46:33 cover that path.

## Evidence (Loki HTTP API, queried from a throwaway `curlimages/curl` container on the internal `logging` network)

Failed login (query `{job="securelearn", outcome="DENIED"} |= "\"event\": \"auth.login\""`):

```
stream: {job="securelearn", level="INFO", outcome="DENIED", stream="stderr", filename="/var/lib/docker/containers/46a014d7.../46a014d7...-json.log"}
{"ts": "2026-12-06T13:44:21.279636+00:00", "level": "INFO", "logger": "securelearn.security", "message": "audit",
 "request_id": "a24812d13ba07c20384315fd9dd537aa", "user_id": null, "ip": "<client-ip>", "event": "auth.login",
 "outcome": "DENIED", "object_type": "", "object_id": "", "actor_role": ""}
```

* The query documented in `docs/ops/logging-siem.md`, `{job="securelearn"} | json | event="auth.login" | outcome="DENIED"`,
  returns the same line.
* Alert expression `sum by (ip) (count_over_time({job="securelearn", outcome="DENIED"} | json | event="auth.login" [10m]))`
  returned `{ip="<client-ip>"} 1` (one probe after the switch; the rule's threshold is 10).
* pgAudit: `{job="securelearn"} |= "AUDIT: OBJECT"` returned e.g.
  `2026-12-06 13:46:37.547 UTC [72] lms_app@securelearnLOG:  AUDIT: OBJECT,1,1,READ,SELECT,TABLE,public.audit_logs,"DECLARE ..."` (the
  audit-chain verification reading `audit_logs`; bound values are not logged, `pgaudit.log_parameter=off`).
* Line counts over the last 15 to 20 minutes at 13:48: nginx JSON access lines 23, WAF audit transactions 2 (one is the
  942100 probe), `securelearn.security` events 2, pgAudit lines 3, Postgres `connection authorized` 18, Celery 3,
  6 distinct container log files.
* Redaction: promtail's `replace` stage and the application's redaction filter are unchanged; no token, cookie or password
  appeared in the probe lines.

## Wazuh: not started, and why

* The repository has only an **agent** configuration (`deploy/wazuh/ossec-agent.conf`) for an Ubuntu 24.04 host: it watches
  `/opt/securelearn`, `/etc/ssh`, `/etc/ufw`, `auth.log` and reports to `wazuh-manager.internal:1514`. There is no manager,
  indexer or dashboard definition, and that manager name resolves nowhere.
* This host is Windows 11 with Docker Desktop. The Linux paths, UFW, fail2ban and auditd sources do not exist here, so the agent
  configuration does not apply as written; a Windows agent would need a new configuration.
* A single-node Wazuh server (manager + indexer + dashboard) would fit in memory (about 4 to 8 GB against about 28 GiB free in
  the Docker VM), but it is a new deployment, not the existing configuration: it needs its own compose file, certificates,
  `vm.max_map_count=262144` in the WSL2 kernel (a host-level change) and custom rules for the alerts listed in
  `docs/ops/logging-siem.md`. Not done in this task. Loki already covers log collection and search for the live stack.

## Gaps that remain (honest status)

* **No automatic alerting.** Loki has no ruler or Alertmanager configured and there is no Grafana, so the alert rules in
  `docs/ops/logging-siem.md` are queries that can be run, not alerts that fire and page someone.
* **Same host.** Loki runs on the application host, not on the separate log host the policy asks for, so a compromise of this
  host could erase its logs.
* **No container name label.** Without the Docker socket, promtail labels streams by log file path (container ID), not by
  service name; queries select by content (`|= "securelearn.security"`, `|= "AUDIT:"`).
* Access to Loki: internal Docker network only (no published port); there is no per-user authentication. Retention is
  configured as 12 months (`retention_period: 8760h`) but has not been exercised.
* Host-level sources (FIM, auth.log, firewall) are not collected (Wazuh).

## Rollback

* Stop log shipping: `$LIVE stop loki promtail` then `$LIVE rm -f loki promtail` (the `securelearn_loki_data` and
  `securelearn_promtail_positions` volumes hold only log copies).
* Revert the log driver: remove the `x-json-logs` block and the five `logging: *json-logs` lines from `deploy/compose/prod.yml`
  and recreate the same five services with `--no-deps --no-build`. Not needed for the site to work.
