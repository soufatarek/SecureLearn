# Ops checks, 2026-11-29

## P1-2 Demo password rotation
- New random 24-char password generated on the host into `secrets/demo_password` (git-ignored); never printed.
- All 8 `@demo.securelearn.invalid` accounts: `set_password` + `revoke_user_sessions` (run inside securelearn-backend-1).
- Mixed-case email check: 0 case-insensitive duplicate emails, 0 emails stored with upper-case letters.

## P1-3 Audit-chain anchoring scheduled
- Celery beat embedded in the worker (`-B`), task `audit.anchor_audit_chain`, hourly (`crontab(minute=0)`).
- Live run: worker log `Task audit.anchor_audit_chain succeeded ... {'last_id': 49, 'rows': 49, ... 'signature': ...}`; `beat: Starting...` on worker start.

## P3-3 On-disk log check for passwords/cookies
- nginx: `/var/log/nginx/{access,error}.log` are symlinks to stdout/stderr; containers are read-only, so there are no log files on disk.
- backend: the only `*.log` files are apt/dpkg build logs.
- WAF: ModSecurity audit log goes to /dev/stdout with parts AHZ (no request/response headers or bodies).
- Pattern `password=|"password":"..."|sessionid=|csrftoken=|Set-Cookie|Cookie:|Authorization:` over `docker logs` of nginx, backend, worker and postgres, and over repo-local *.log files: 0 matches.
- Limit: the stack was recreated today, so the container logs cover a short window.

## P1-4 OWASP ZAP baseline (through the WAF)
- `zap-baseline.py` (ghcr.io/zaproxy/zaproxy:stable) against the WAF on :9443 (Host header rewritten to localhost:9443 so Django's ALLOWED_HOSTS accepts it).
- Result: FAIL 0, WARN 4 (Re-examine Cache-control, Storable and Cacheable Content, Modern Web Application, COEP header missing), PASS 64.
- Reports: `scans/2026-11-29/zap-baseline.{html,json}`, console: `zap-baseline-console.txt`.

## P3-2 Local mail catcher
- Compose profile `mail` (Mailpit, UI on 127.0.0.1:8025). Run: `EMAIL_HOST=mailpit EMAIL_PORT=1025 EMAIL_USE_TLS=false docker compose --profile mail up -d`.
- First try with STARTTLS and a self-signed Mailpit cert: the worker refused it (`CERTIFICATE_VERIFY_FAILED`), which shows SMTP certificates are verified. So `EMAIL_USE_TLS` became env-driven (default true), and deploy/compose/prod.yml pins it to "true".
- Live: a `new_device` security email for student@demo was queued, sent by the worker and shown in Mailpit ("New sign-in to your SecureLearn account").

## P2-1 Cloudflare go-live (securelearn.online)
- Cloudflare (via cf CLI): Origin CA cert (securelearn.online, *.securelearn.online, chain verified against the Origin CA RSA root); remotely-managed tunnel "securelearn" with ingress securelearn.online -> https://waf:8443 (originServerName verified); proxied apex CNAME -> tunnel; Turnstile widget (managed); SSL Full (strict), Always Use HTTPS, min TLS 1.2.
- Stack: `docker compose -f docker-compose.yml -f deploy/compose/prod.yml --profile waf --profile edge up -d`; nginx/waf unpublished; WAF -> nginx TLS verified against the Origin CA root (nginx alias origin.securelearn.online).
- Outside checks: edge cert Let's Encrypt for securelearn.online; HTTP->HTTPS 301; security headers present (CSP, HSTS preload, XFO DENY, nosniff, COOP, CORP, Permissions-Policy, Referrer-Policy); /turnstile-site-key returns the real site key; XSS probe blocked by the WAF (403); nginx logs the caller's real public IP; WAF default CORS headers removed.
- Reviews: passed the full test suite and verification checks (WAF->nginx verification positive and negative tests, no published ports, spoofed CF-Connecting-IP never reaches the origin, __Host- CSRF cookie Secure/HttpOnly/SameSite=Strict, no test-config warning). Security code review findings fixed the same night:
  - F1 (high): 4 staff demo accounts without MFA (sysadmin, registrar, auditor, instructor_math) set to SUSPENDED and their sessions revoked until MFA is enrolled (done in the Django shell, so there is no audit-log row).
  - F3 (medium): nginx moved off the "edge" network onto an internal "origin" network shared only with the WAF; a container on "edge" times out connecting to nginx (WAF bypass closed). nginx trusts CF-Connecting-IP from the WAF at 172.31.252.3; the real client IP is logged again.
  - F5: WAF pins origin.securelearn.online via extra_hosts (never resolved through public DNS).
