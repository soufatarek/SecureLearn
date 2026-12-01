# Cloudflare edge hardening (P2-5), 2026-11-30

Zone: securelearn.online (Free plan). Applied with the `cf` CLI after user approval.

| Control | Setting | Verified |
|---|---|---|
| Auth rate limit | http_ratelimit rule: `starts_with(http.request.uri.path, "/api/v1/auth/")`, 10 req / 10 s per IP+colo, block 10 s | 14 rapid GETs to /api/v1/auth/rl-probe: 404 x7 then 429 (block) |
| Bot Fight Mode | fight_mode=true, enable_js=true | bot-management get shows fight_mode true; homepage still 200 |
| DNSSEC | enabled, ECDSAP256SHA256, key tag 2371 | status "pending"; domain is on Cloudflare Registrar, so the DS record is published automatically (usually within a few hours) |
| SPF | TXT `v=spf1 -all` | nslookup via 1.1.1.1 |
| DMARC | TXT `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` | nslookup via 1.1.1.1 |
| DKIM | null key TXT on `*._domainkey` (`v=DKIM1; p=`) | created |
| MX | null MX (`0 .`, RFC 7505) | nslookup shows mail exchanger = (root) |

DS record (published automatically by Cloudflare Registrar):
`securelearn.online. 3600 IN DS 2371 13 2 C9B495EABAF00FA5B75E3C007746E52DC4B6F23E6320A55B15DBAE22CAA1B80B`

## Update 2026-12-01

| Control | Setting | Verified |
|---|---|---|
| CAA | `0 issue` letsencrypt.org, pki.goog, ssl.com (Cloudflare adds its own CA set, issue + issuewild, automatically) | DoH query to 1.1.1.1 returns 10 CAA records: comodoca, digicert, letsencrypt, pki.goog, ssl.com |
| DNSSEC | still "pending" about 12 h after enabling | DS query at the .online registry (via 1.1.1.1 DoH) returns no DS record, so the chain of trust is not active yet. Check in the dashboard (DNS > Settings) |
| Edge settings re-checked | SSL Full (strict), min TLS 1.2, TLS 1.3 on, Always Use HTTPS, 0-RTT off, Browser Integrity Check on | `cf zones settings get`; HSTS (max-age 63072000, includeSubDomains, preload) is sent by the origin and seen in `curl -I` |
| Registrar | locked, WHOIS redaction | auto-renew is OFF; expires 2027-11-28 (left off on purpose: renewing costs money) |

Still manual: Cloudflare account 2FA (dashboard only, no API).
Note: the null MX and SPF -all must be replaced when the production SMTP relay (P2-6) is set up.
