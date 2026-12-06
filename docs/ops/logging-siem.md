# Logging, Loki, Wazuh

Policy (design section 6): JSON logs in UTC with request ID, user, role, IP, outcome; 12 months retention, 90 days
hot; readable only by Security Auditor and System Administrator; shipped to a separate host so a compromised
application host cannot erase its own trail. Application logs exclude secrets and personal data (redaction in
`apps/core/logging.py`, `pgaudit.log_parameter=off`, promtail `replace` stage as a second filter). The WAF is the
exception described below: it can record fragments of user input that trigger a rule.

| Source | Content | Reaches |
|---|---|---|
| nginx | JSON access log (`$uri` only: query strings, e.g. tokens, never logged) | docker logs -> promtail/Wazuh |
| waf | ModSecurity JSON audit log (`MODSEC_AUDIT_LOG=/dev/stdout`, parts `AHZ`: no headers or bodies, but `Matched Data` can hold fragments of inspected input such as submission text or query strings; credentials and session/CSRF cookies are excluded from inspection) and access log (full request line, including query strings). Client address: `cf_connecting_ip` from rule `10004`, because `client_ip` is the TCP peer | same |
| backend / worker | JSON app and `securelearn.security` events (`event`, `outcome`) | same |
| postgres | connections, DDL, pgAudit `AUDIT:` lines (session DDL/role, object access to sensitive tables) | same |
| clamav / freshclam | clamd and signature-update logs (json-file driver, 10 MB x 3). Detections themselves are logged by the worker as `upload.malware` | same |
| host | auth.log, ufw.log, fail2ban/crowdsec, auditd | Wazuh agent |

Backup outcomes are audit rows by the `SERVICE:backup` actor (`backup.dump.ok`, `backup.base.failed`,
`backup.restore_test.ok` ...), written by `manage.py record_backup_event` and shown on the CISO dashboard (`GET audit/dashboard/`).
Critical SIEM rule (demo seeding in production). Any audit row with `actor_role` `SERVICE:demo-seed` or
`SERVICE:loadtest`, and any `mfa.totp.enrol` row with no actor (`actor_id` empty), is Critical: it means the demo seed
tool created accounts with pre-enrolled TOTP secrets derived from a seed. The tools refuse to run unless every host is
local and every user e-mail ends in `.securelearn.invalid`, so such a row on a real deployment means that guard was
bypassed or the settings were tampered with. Treat it as a possible backdoor: preserve logs, disable the accounts,
and rotate the staff credentials (`docs/ops/incident-response.md`). Exception to expect: the live site is itself a
demo deployment (see `docs/ops/deploy.md`, "Demo deployment status"), so rows from the original seeding run exist
there; alert on rows newer than the recorded seeding date.

## Loki + Promtail (profile `logging`)

```sh
docker compose --profile logging up -d loki promtail
# live host (securelearn.online): always with the live file set, and --no-deps so nothing else is recreated
docker compose -f docker-compose.yml -f deploy/compose/prod.yml -f deploy/compose/mailcatcher.yml \
  --profile waf --profile edge --profile storage --profile mail --profile logging up -d --no-deps --no-build loki promtail
```

Live status: Loki and promtail run on the live stack since 6 December 2026 and a failed login reaches Loki within 10 s
(`docs/evidence/2026-12-06-monitoring.md`). No ruler, Alertmanager or Grafana is configured, so the alert rules below are
queries an operator runs, not pages; Loki runs on the application host, not on a separate log host; Wazuh is not deployed.

* Log driver: promtail reads only Docker's `json-file` logs. Docker Desktop defaults to the `local` driver, which promtail
  cannot read, so `deploy/compose/prod.yml` pins `json-file` (10 MB x 3) for postgres, backend, worker, nginx and waf.
  Check with `docker inspect <container> --format '{{.HostConfig.LogConfig.Type}}'`.
* Query from the host (Loki has no published port): `docker run --rm --network securelearn_logging curlimages/curl -s -G
  http://loki:3100/loki/api/v1/query_range --data-urlencode 'query={job="securelearn", outcome="DENIED"}'`.

* `deploy/logging/loki.yml`: single binary, filesystem store, compactor retention 8760 h (12 months).
* `deploy/logging/promtail.yml`: reads Docker json-file logs read-only (no Docker socket), parses JSON
  lines, labels `level` and `outcome` only (low cardinality; request IDs stay in the line), redacts
  token/password-looking values.
* Loki sits on the internal `logging` network. For a separate log host, run the same two services there, publish Loki
  only on the VPN interface, and set promtail's client URL to it (use TLS and a reverse proxy with auth).
* Promtail is in upstream maintenance mode; Grafana Alloy reads the same pipeline stages. Plan the migration with
  Dependabot's Docker updates.
* Example queries (LogQL): failed logins `{job="securelearn"} | json | event="auth.login" | outcome="DENIED"`;
  mass export `{job="securelearn"} |= "export.mass"`; pgAudit reads of profiles
  `{job="securelearn"} |= "AUDIT: OBJECT" |= "user_profiles"`.

## Wazuh agent

Install on the host (FIM and rootcheck need host visibility):

```sh
# repository and package per the Wazuh docs, with WAZUH_MANAGER and an enrolment password from Vault
apt-get install wazuh-agent
# merge deploy/wazuh/ossec-agent.conf into /var/ossec/etc/ossec.conf, set the manager address
systemctl enable --now wazuh-agent
```

`deploy/wazuh/ossec-agent.conf` enables FIM on deployment files, SSH/UFW/Fail2ban config, the secrets directory (metadata
only), CIS SCA, host logs and the container JSON logs. Active response is disabled; blocking is done by
CrowdSec/Fail2ban or manually by the IC.

Alerts to define on the manager (custom rules on the JSON decoder): `event=token.refresh_reuse` (a rotated refresh
token was replayed: possible cookie theft, the token family is already revoked), `event=session.drift` (device binding
changed mid-session; many from one prefix is worth a look), `event=upload.malware` (ClamAV detection, the file is in
quarantine), `event=upload.clean_without_file`, `event=export.mass`, `event=breakglass.grant`, `event=breakglass.mfa_reset`, `event=breakglass.reactivate`, `event=breakglass.denied`,
>=10 `auth.login` DENIED per IP in 10 minutes, any pgAudit DDL outside a deploy window, reads of `user_profiles` by a
role other than `lms_app`/`lms_audit`, ModSecurity anomaly score >= 15, FIM change in `secrets/` or `deploy/`.
Route High/Critical alerts to the on-call phone (incident response, `docs/ops/incident-response.md`).
