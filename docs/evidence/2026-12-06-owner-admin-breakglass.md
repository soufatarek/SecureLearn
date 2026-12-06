# Owner SYSADMIN account: one-off break-glass grant (6 December 2026)

## What was done
At 16:18 UTC on 6 December 2026 the owner's administrator account `seiftarek@securelearn.online` was created on the live site and given SYSADMIN at university scope from the server console. The grant is recorded as made by `sysadmin@demo.securelearn.invalid`.

- User id `180339d0-a669-48c8-8340-e2d73ded848e`, status ACTIVE, created with no usable password. The owner sets it through the normal password-reset flow, so nobody else ever handles the password.
- Grant id `12ccdaa2-0c27-4002-8e90-414c5e90a594` (SYSADMIN, UNIVERSITY scope).
- Audit events: `user.create`, `role.grant` and `role.grant.sysadmin` (all SUCCESS). A CRITICAL `breakglass.grant` alert event was logged with `approver2_id` empty and the reason stated.
- `verify_audit_chain` after the grant: Audit chain OK (138 rows)

## Why this was an exception
SYSADMIN grants follow the two-person rule (SPEC D13): the API refuses them, and `grant_sysadmin` needs two distinct active SYSADMINs to approve. `bootstrap_sysadmin` only works while no SYSADMIN exists. The live site had exactly one SYSADMIN, so the owner's account could not be created through any normal route. The system owner approved a single recorded console grant. No code was changed, and the two-person rule applies to every later SYSADMIN grant.

## Residual points
- This grant had one approver, not two. It is visible in the audit log and the alert stream, and it should be reviewed at the next access review (docs/ops/access-review.md).
- The account must enrol MFA at first sign-in, as every staff account does.
- The account has SYSADMIN only and no grade access, in line with separation of duties.
- The demo accounts are kept for markers (SRS constraint 4).
