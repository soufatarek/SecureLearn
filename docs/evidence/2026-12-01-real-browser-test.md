# P2-2 Real-browser test, 2026-12-01 (Chrome 158, Windows 11, https://securelearn.online)

| Step | Result | Notes |
|---|---|---|
| Staff password sign-in (hod_cs) | PASS | Audit `auth.login.password` SUCCESS 22:36:55 UTC; app moved to /login/mfa. |
| Passkey registration on Security page | NOT RUN | hod_cs already had one WebAuthn factor (created 2026-11-18, before go-live). A new registration needs a signed-in session and the emailed enrolment code (D26); no mail relay exists (R19). |
| Passkey sign-in (second factor) | FAIL | `POST /api/v1/auth/login/mfa/webauthn/options/` returned 200, but Chrome reported no passkey for the site and no verify request followed. Cause: production has no `WEBAUTHN_RP_ID` or `FRONTEND_ORIGIN`, so both fall back to the `base.py` defaults (`localhost`, `https://localhost:8443`). The existing passkey was registered for localhost. |
| Log out / log back in with passkey | NOT RUN | Blocked by the step above. |
| 3 failed password logins show Turnstile | PASS | student@demo.securelearn.invalid, 3 deliberately wrong passwords (audit DENIED x3). After the 3rd the "Human check" widget rendered. |
| Turnstile can be passed | PASS | Widget solved itself (managed mode, "Success!"). The next submit with the token got the normal "Invalid email or password" answer, not a CAPTCHA error, so the server accepted the token. |

Evidence: `screenshots/2026-12-01_task4_turnstile-after-3-failures.png`.

Follow-up found: set `WEBAUTHN_RP_ID=securelearn.online` and `FRONTEND_ORIGIN=https://securelearn.online` in the production environment. `FRONTEND_ORIGIN` also builds the password-reset links, so those currently point at localhost. Consider making `prod.py` refuse to start with the localhost defaults, as it already does for Turnstile (D18).

## Retest after fix (2026-12-01)

Retest on https://securelearn.online in Chrome 158 on Windows 11, after deploying the fixes: `WEBAUTHN_RP_ID` and `FRONTEND_ORIGIN` set for securelearn.online (production now refuses localhost values), a temporary Mailpit mail catcher for enrolment codes, the rebuilt frontend with the enrolment-code step, and the row-lock fix described below. Before the retest, hod_cs's old localhost passkey was removed and sysadmin was reactivated with the audited `recover_account` command. Times are UTC, from the audit log or the session list; local time was UTC+2, so local dates are 1 December. The tester typed every password, enrolment code and Windows Hello approval; none appear in the screenshots.

| Step | Account | Check | Result | Time (UTC) | Screenshot |
|---|---|---|---|---|---|
| 1a | hod_cs | Password sign-in gives an enrolment-only session (no roles, no permissions, `mfa_enrolment_required: true`) | PASS | 30 Nov 23:17 | `2026-12-01_retest_1a-hod-enrolment-only.png` |
| 1b | hod_cs | Enrolment code requested on the Security page and delivered to Mailpit | PASS | 30 Nov 23:24 (re-sent 23:35) | `2026-12-01_retest_1b-hod-code-requested.png`, `2026-12-01_retest_1b-hod-mailpit-code-received.png` |
| 1c | hod_cs | Passkey registered with the password, the enrolment code and Windows Hello | PASS (second attempt; the first click never reached the server) | 30 Nov 23:36:51 | `2026-12-01_retest_1c-hod-passkey-registered.png` |
| 1d | hod_cs | Sign out, then sign in with password + passkey; HOD role and permissions restored | PASS | 30 Nov 23:38 | `2026-12-01_retest_1d-hod-passkey-signin.png` |
| 2a | sysadmin | Password sign-in gives an enrolment-only session | PASS | 30 Nov 23:40 | `2026-12-01_retest_2a-sysadmin-enrolment-only.png` |
| 2b-a | sysadmin | Password sign-in after the fix; Security page shows the MFA-required notice and a reduced menu | PASS | 1 Dec 00:23:22 | `2026-12-01_retest_2b-a-sysadmin-signed-in.png` |
| 2b-b | sysadmin | "E-mail me an enrolment code" accepted (HTTP 202) | PASS | 1 Dec 00:23:57 | `2026-12-01_retest_2b-b-sysadmin-code-requested.png` |
| 2b-c | sysadmin | Newest Mailpit message to sysadmin is the enrolment code mail | PASS | 1 Dec 00:24 | `2026-12-01_retest_2b-c-sysadmin-mailpit-code.png` |
| 2b-d | sysadmin | Second factor added (the tester chose a passkey); enrolment code consumed | PASS | 1 Dec 00:25:46 | `2026-12-01_retest_2b-d-sysadmin-passkey-added.png` |
| 2b-e | sysadmin | Sign out, then sign in with password + passkey; SYSADMIN role active | PASS | 1 Dec 00:27:26 | `2026-12-01_retest_2b-e-sysadmin-mfa-signin.png` |
| 2b-f | sysadmin | Admin pages load: Users (account list) and System settings (prod, debug off, MFA required for staff) | PASS | 1 Dec 00:28:35 | `2026-12-01_retest_2b-f-sysadmin-admin-users.png`, `2026-12-01_retest_2b-f-sysadmin-admin-system.png` |

Defect found during the first attempt at 2b (30 Nov 23:41 UTC). Two passkey registrations for sysadmin timed out after 30 seconds (HTTP 504), and later audited requests queued behind them. The step-up check held `SELECT ... FOR UPDATE` on the user's row in the request transaction. A denied attempt is written at once on the separate audit connection, and that audit row's foreign key to `users` needs a `FOR KEY SHARE` lock on the same row when it commits. The request was therefore waiting on its own audit write while holding the audit-chain advisory lock. The stuck session was cleared, and the row locks in the login and step-up paths now use `FOR NO KEY UPDATE` (`select_for_update(no_key=True)`), which does not conflict with foreign-key checks. Steps 2b-a to 2b-f were run after that fix was deployed and completed without delays.

Still open: the authenticator-app (TOTP) enrolment path was not exercised in this retest, because both accounts enrolled a passkey. The registrar, auditor and instructor_math accounts are still suspended, and the Users page shows instructor_cs without MFA.
