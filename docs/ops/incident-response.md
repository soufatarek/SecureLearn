# Incident response runbook (NIST SP 800-61 Rev. 2)

Applies to any suspected compromise of confidentiality, integrity or availability of SecureLearn, including
personal-data breaches (students' national ID, contact data, grades). **Breaches of personal data must be reported
to the supervisory authority within 72 hours of becoming aware**, and to affected data subjects without undue delay
when the risk is high.

## Roles

| Role | Responsibility |
|---|---|
| Incident Commander (IC) | System Administrator on call; owns decisions, timeline and the incident log |
| Security Auditor | Independent evidence review; reads audit log and SIEM; verifies the audit hash chain |
| Data Protection Officer (DPO) | Breach assessment, regulator and data-subject notices, 72-hour clock |
| Communications lead | University communications; approves public statements |
| Scribe | Records every action with UTC time and who did it |

## 1. Preparation (continuous)

* Controls: WAF, MFA for staff, RBAC, insert-only hash-chained audit log, pgAudit, Wazuh FIM, Loki, encrypted backups,
  tested restores (`docs/ops/backup-restore.md`), access reviews (`docs/ops/access-review.md`).
* Keep: contact list (on paper in the server room and in the VPN-only wiki), break-glass SYSADMIN procedure
  (`grant_sysadmin`, two approvers), Cloudflare and registrar emergency contacts, offline copy of this runbook.
* Exercise: one tabletop per term; one restore drill per term.

## 2. Detection and analysis

Sources: Wazuh/Loki alerts (`export.mass`, `breakglass.grant`, `breakglass.mfa_reset`, `breakglass.reactivate`, `breakglass.denied`, repeated `auth.login` DENIED, DDL outside a deploy
window, pgAudit reads of `user_profiles` by an unexpected role, WAF anomaly spikes, FIM changes), user reports,
`security@` mailbox (security.txt), Cloudflare notifications, Dependabot/Trivy criticals.

1. Open the incident log; record detection time **T0 (the "aware" moment, start of the 72-hour clock)**.
2. Triage and classify:

| Severity | Examples | Initial response |
|---|---|---|
| Critical | confirmed personal-data exfiltration, DB or host compromise, key exposure, ransomware | IC + DPO + management immediately, 24/7 |
| High | account takeover of staff, audit-chain break, active attack on the login | IC within 30 min |
| Medium | failed restore test, WAF bypass attempt, vulnerable dependency actively exploited | next business hour |
| Low | single failed-login spike, scanner noise | log and watch |

3. Scope with evidence, read-only first: `GET /api/v1/audit/logs/` and `/security-events/` (Security Auditor),
   `manage.py verify_audit_chain` (a break means tampering or a restore gap), Loki queries by request ID/IP/user,
   pgAudit lines, Wazuh FIM. Preserve copies of logs before any rotation.
4. Decide: is personal data involved? (If unsure, treat as yes until disproved.) Document the reasoning.

## 3. Containment, eradication, recovery

Containment (choose the least disruptive effective action, record each):

* Revoke sessions: suspend the user (API `PATCH /admin/users/{id}/` status) which revokes all sessions; or flush Redis
  to log everybody out (`docker compose exec redis redis-cli -a ... FLUSHDB`, then force password resets).
* Block at the edge: Cloudflare WAF custom rule or IP block; Fail2ban/CrowdSec ban; set `MODSEC_RULE_ENGINE=On` and
  raise `CRS_PARANOIA`.
* Isolate: `docker compose stop nginx waf cloudflared` (site offline, data safe) or disconnect the host from the network.
* Credentials: rotate every secret that could be exposed (Vault, DB roles, Django key, Turnstile, tunnel token);
  rotate field-encryption keys if key exposure is suspected (`docs/ops/key-rotation.md`).
* Do not wipe the host before forensic images/volume snapshots are taken.

Eradication: remove malware/persistence, patch the root cause, rebuild images from a clean checkout (`--pull`), rebuild the host if
integrity is in doubt. Recovery: restore from the last known-good backup if data integrity is in doubt, verify the
audit chain, return service in stages, monitor closely for 14 days.

## 4. Notifications and the 72-hour clock

| When | Action | Owner |
|---|---|---|
| T0 | Start the clock; DPO informed immediately | IC |
| T0 + 24 h | DPO decides whether the breach is notifiable (risk to individuals); draft the notice with facts known | DPO |
| **T0 + 72 h at the latest** | **Notify the supervisory authority** (nature of breach, categories and approximate number of subjects and records, DPO contact, likely consequences, measures taken). If not all facts are known, send a phased initial notice and follow up | DPO |
| Without undue delay (high risk) | Notify affected data subjects in plain language with advice (reset password, watch for phishing) | DPO + Communications |
| As contracts require | Processors/partners (Cloudflare, email provider) | IC |

Log every breach, notifiable or not, with facts, effects and remedial action (accountability record).

## 5. Post-incident activity

Blameless review within 5 working days: timeline, root cause, what worked, detection gap, owners and due dates for
actions; update runbooks, Semgrep/WAF/Wazuh rules and tests; track actions to closure; report to the security
committee. Retain the incident file for the audit-log retention period (12 months minimum).

## Recovering a staff account

Use when a staff member is locked out: a passkey bound to an old RP ID (for example `localhost`), a lost factor, or
an account left SUSPENDED or LOCKED. Run on the server console only; console access is the control.

1. Verify the owner's identity out of band before touching the account.
2. Order used on 1 December 2026: rebuild the image, recreate `backend` and `worker` with the prod overlay (and the
   mail-catcher overlay while it is active, see `deploy.md`), then run the commands below.
3. Remove every factor: `docker compose exec backend python manage.py recover_account --user <email> --reset-mfa`.
   This deletes all second factors, clears `mfa_enabled`, revokes all sessions and sends the owner an
   "MFA changed" notice.
4. Reactivate: `... recover_account --user <email> --reactivate` moves SUSPENDED or LOCKED to ACTIVE and clears the
   lockout counters. Both flags can be given in one run.
5. Audit and alerts: each change writes an audit entry with actor role SYSTEM (`mfa.reset`, `user.status`) and
   raises a `breakglass.*` alert (`breakglass.mfa_reset` is critical, `breakglass.reactivate` and
   `breakglass.denied` are warnings). Check them with `verify_audit_chain` and the SIEM afterwards.
6. The owner signs in with the password, gets an enrolment-only session, and enrols a new factor with the code
   emailed (D26). The code must go only to the verified owner.

## Quick reference

```sh
docker compose exec backend python manage.py verify_audit_chain
docker compose logs --since 2h nginx waf backend | grep <request-id>
docker compose exec postgres psql -U postgres securelearn -c "select usename, count(*) from pg_stat_activity group by 1"
```
