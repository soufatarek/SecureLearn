# Access review runbook

Purpose: least privilege over time. Privileges are only ever those in active `user_roles` grants, so the review
is a review of grants, plus the infrastructure accounts around the application.

## A. Application grants (every term, within 2 weeks of term start)

Owners: Heads of Department (their department and its offerings, permission `role.review`), the System
Administrator (university-wide roles and all STAFF with MFA gaps), the Security Auditor (independent sample, 10%).

1. Open **Admin > Access review** (`GET /api/v1/rbac/access-review/`). Each row shows user, role, scope, validity,
   granted by and the last review.
2. For each grant choose **Confirm** (`POST .../confirm/`, audited `role.review.confirm`) or **Revoke**
   (`POST .../revoke/`, audited). Revoke when: the person left or changed role, a COURSE grant outlived the term,
   the grantee no longer needs it, the grantor cannot justify it.
3. Check the special cases: every REGISTRAR and AUDITOR grant, all SYSADMIN holders (must be at least two, never
   shared), `valid_to` present on every INSTRUCTOR COURSE grant, staff without a registered MFA factor.
4. Separation of duties: no one holds both grade entry and grade approval for the same offering; the Security Auditor
   does not hold `role.grant`.
5. Evidence: export the review result (`report.export` is audited) or screenshot with timestamp; the Security Auditor signs off. Unreviewed grants after
   30 days are escalated to the Dean.

## B. Infrastructure accounts (quarterly)

| Item | Check |
|---|---|
| Linux accounts / `securelearn-admins` group | only current admins; Ed25519 keys; no password login; remove leavers the same day |
| WireGuard peers | one peer per admin; remove stale keys |
| GitHub | org members, branch protection (required check `CI gate`, review required), deploy keys, Actions secrets |
| Cloudflare | members and API tokens, Zero Trust policies, tunnel token age |
| Vault | AppRoles, policies, active tokens, audit device on |
| Database roles | `select rolname, rolsuper, rolbypassrls from pg_roles` : only `postgres` super; `lms_app` NOBYPASSRLS; no extra roles |
| Backup custodians | both key custodians confirmed; test decrypt of a recent backup |
| security.txt | `Expires` renewed (Dockerfile copy: `deploy/nginx/security.txt`) |

## C. Leavers and role changes

Same day: suspend the account (revokes sessions), end grants, remove VPN/SSH/GitHub/Cloudflare access, rotate any
shared secret they knew. Record in the access log.
