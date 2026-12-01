# Logging, Loki, Wazuh

Policy (design section 6): JSON logs in UTC with request ID, user, role, IP, outcome; **12 months retention, 90 days
hot**; readable only by Security Auditor and System Administrator; shipped to a separate host so a compromised
application host cannot erase its own trail. Application logs exclude secrets and personal data (redaction in
`apps/core/logging.py`, `pgaudit.log_parameter=off`, promtail `replace` stage as a second filter). The WAF is the
exception described below: it can record fragments of user input that trigger a rule.

| Source | Content | Reaches |
|---|---|---|
| nginx | JSON access log (`$uri` only: query strings, e.g. tokens, never logged) | docker logs -> promtail/Wazuh |
| waf | ModSecurity JSON audit log (`MODSEC_AUDIT_LOG=/dev/stdout`, parts `AHZ`: no headers or bodies, but `Matched Data` can hold fragments of inspected input such as submission text or query strings; credentials and session/CSRF cookies are excluded from inspection) and access log (full request line, including query strings). Client address: `cf_connecting_ip` from rule `10004`, because `client_ip` is the TCP peer | same |
| backend / worker | JSON app and `securelearn.security` events (`event`, `outcome`) | same |
| postgres | connections, DDL, pgAudit `AUDIT:` lines (session DDL/role, object access to sensitive tables) | same |
| host | auth.log, ufw.log, fail2ban/crowdsec, auditd | Wazuh agent |

## Loki + Promtail (profile `logging`)

```sh
docker compose --profile logging up -d loki promtail
```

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

Install on the **host** (FIM and rootcheck need host visibility):

```sh
# repository and package per the Wazuh docs, with WAZUH_MANAGER and an enrolment password from Vault
apt-get install wazuh-agent
# merge deploy/wazuh/ossec-agent.conf into /var/ossec/etc/ossec.conf, set the manager address
systemctl enable --now wazuh-agent
```

`deploy/wazuh/ossec-agent.conf` enables FIM on deployment files, SSH/UFW/Fail2ban config, the secrets directory (metadata
only), CIS SCA, host logs and the container JSON logs. Active response is disabled; blocking is done by
CrowdSec/Fail2ban or manually by the IC.

Alerts to define on the manager (custom rules on the JSON decoder): `event=export.mass`, `event=breakglass.grant`, `event=breakglass.mfa_reset`, `event=breakglass.reactivate`, `event=breakglass.denied`,
>=10 `auth.login` DENIED per IP in 10 minutes, any pgAudit DDL outside a deploy window, reads of `user_profiles` by a
role other than `lms_app`/`lms_audit`, ModSecurity anomaly score >= 15, FIM change in `secrets/` or `deploy/`.
Route High/Critical alerts to the on-call phone (incident response, `docs/ops/incident-response.md`).
