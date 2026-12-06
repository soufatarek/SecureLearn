# Operations documentation (WP7)

| Document | Contents |
|---|---|
| [deploy.md](deploy.md) | Architecture and networks, trusted client IP, first deployment, PostgreSQL TLS (`verify-full`), pgAudit, ModSecurity/CRS, Cloudflare Tunnel, Turnstile keys and `/turnstile-site-key`, updates, CI/CD |
| [vault.md](vault.md) | Vault Agent templates rendering `/run/secrets/*`, AppRole, rotation |
| [key-rotation.md](key-rotation.md) | `manage.py rotate_field_keys` procedure |
| [backup-restore.md](backup-restore.md) | Nightly encrypted dump, WAL archiving, 35-day retention, restore test, full restore, PITR |
| [incident-response.md](incident-response.md) | NIST SP 800-61 lifecycle, severities, 72-hour breach reporting |
| [access-review.md](access-review.md) | Termly application and quarterly infrastructure access review |
| [logging-siem.md](logging-siem.md) | Loki/Promtail and Wazuh agent |
| [hardening.md](hardening.md) | UFW, Fail2ban/CrowdSec, SSH, CIS Level 1 map, egress allow-list, patching |

Config lives in `deploy/` (nginx, postgres, vault, logging, wazuh, hardening, backup, compose overlay) and
`.github/` (CI, Semgrep rules, Dependabot, Gitleaks, ZAP rules).

Compose profiles: `waf`, `edge`, `vault`, `logging`, `mail`, `test`, `loadtest` (with `deploy/compose/loadtest.yml` only). Local development uses `sh deploy/scripts/init-secrets.sh`
(test-only secrets, including Cloudflare's always-pass Turnstile test secret) and `docker compose up -d --build`.
