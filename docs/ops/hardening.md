# Host hardening: UFW, Fail2ban/CrowdSec, SSH, CIS Level 1, egress allow-list

Target host: Ubuntu 24.04 LTS, LUKS full-disk encryption (set at install), locked room with UPS. Scripts live in
`deploy/hardening/`. Review them before running; they change firewall and SSH settings (keep a console session open).

```sh
sudo bash deploy/hardening/apply-hardening.sh        # packages, sysctl, sshd drop-in, fail2ban, auto-updates
sudo ADMIN_VPN_CIDR=10.8.0.0/24 bash deploy/hardening/ufw.sh
```

## UFW (deploy/hardening/ufw.sh)

* Default deny incoming, outgoing and routed. SSH only on `wg0` from the admin VPN subnet, rate-limited.
* No inbound web port: users arrive through the Cloudflare Tunnel (outbound 443/7844). The router firewall mirrors
  this: deny all inbound except the WireGuard UDP port.
* Outbound allow-list for the host: DNS, NTP, 80/443 (apt, registry), 7844 (tunnel), WireGuard, Wazuh 1514/1515.
* Docker bypasses UFW for published ports; the stack publishes nothing in production, and container egress is
  controlled in the `DOCKER-USER` chain (next section).

## Egress allow-list (deploy/hardening/egress-allowlist.sh)

Only the `egress` network and the ClamAV update network (`clamav_updates`, freshclam only; clamd has no route out) can leave the host. `EGRESS_SUBNET` takes both subnets, comma-separated. `apply` drops metadata/link-local (169.254.0.0/16) and private ranges
first, then allows `api.pwnedpasswords.com:443` (HIBP), `challenges.cloudflare.com:443` (Turnstile),
`database.clamav.net:443` (ClamAV signature updates for the `freshclam` container, WP2) and the SMTP relay
(`SMTP_HOST`/`SMTP_PORT`); everything else is dropped and logged (`sl-egress-drop:`). Re-run hourly (systemd timer or
cron) because destination IPs change. This complements R-NOFETCH (the server never fetches user-supplied URLs).

```sh
sudo EGRESS_SUBNET=$(docker network inspect securelearn_egress -f '{{(index .IPAM.Config 0).Subnet}}') SMTP_HOST=smtp.example.org ./deploy/hardening/egress-allowlist.sh apply
```

## Fail2ban or CrowdSec (pick one per log source)

* Fail2ban (`deploy/hardening/fail2ban/`): `sshd` jail (3 tries, 24 h) and `securelearn-auth` (repeated failed
  login/MFA/reset responses 400/403/429 in the nginx JSON log, 10 in 10 minutes, 2 h ban). Test the filter with
  `fail2ban-regex /var/lib/docker/containers/<id>/<id>-json.log securelearn-auth`.
* CrowdSec (`deploy/hardening/crowdsec/acquis.yaml`): install the nginx, linux, sshd and http-cve collections and the
  firewall bouncer; add the Cloudflare bouncer so bans apply at the edge as well.
* Behind Cloudflare the TCP peer is the tunnel; the real client IP is the `ip` field in the nginx log. Host-level bans
  on that IP do not stop tunnelled traffic, so enforce bans at Cloudflare (API/WAF rule) too.

## SSH and access

`deploy/hardening/sshd_config.d/99-securelearn.conf`: no root login, no passwords, Ed25519 only, listen on the WireGuard
address, group `securelearn-admins`, no forwarding, 3 attempts. Admins reach the server only through WireGuard.

## CIS Ubuntu 24.04 Level 1: implementation map

| CIS area | How it is met | Evidence |
|---|---|---|
| 1 Initial setup: filesystem, AppArmor, bootloader, process hardening | LUKS; AppArmor enabled by `apply-hardening.sh`; `kernel.randomize_va_space=2`, `fs.suid_dumpable=0`; unused filesystems/modules blacklisted (see below) | Wazuh SCA |
| 2 Services | Minimal install, no X11/CUPS/avahi/FTP/telnet; only sshd, docker, wireguard, wazuh, fail2ban/crowdsec | `systemctl list-unit-files --state=enabled` |
| 3 Network | sysctl file `99-securelearn-sysctl.conf` (no redirects/source routing, rp_filter, syncookies, martian logging); **exception**: IP forwarding stays on for Docker | SCA, documented exception |
| 4 Host firewall | UFW default deny, VPN-only SSH | `ufw status verbose` |
| 5 Access, authentication, authorization | sshd drop-in; sudo with log file (`Defaults use_pty, logfile`); password policy N/A for admins (keys + VPN); `securelearn-admins` group | SCA |
| 6 Logging and auditing | auditd, journald persistent, rsyslog, forwarding to Wazuh/Loki; log permissions 0640 | Wazuh |
| 7 System maintenance | file permissions on `/etc/passwd`, `/etc/shadow`; no world-writable files outside tmp; unattended security updates; monthly patch window | SCA |

Additional items to apply at install time (not scripted because they depend on the disk layout): separate `/var`,
`/var/log`, `/tmp` (nodev,nosuid,noexec), `/dev/shm` (nodev,nosuid,noexec); blacklist `cramfs`, `freevxfs`, `jffs2`,
`hfs`, `hfsplus`, `squashfs` (not needed), `udf`, `usb-storage` via `/etc/modprobe.d`; GRUB password; `Defaults logfile=/var/log/sudo.log`.
Run the Wazuh SCA CIS policy (or `usg audit cis_level1_server`) after hardening and file the report; accepted
deviations (IP forwarding, Docker bridge rules) are listed above and reviewed each term.

## Containers

Non-root users (backend 10001, nginx/waf 101, cloudflared 65532), `cap_drop: ALL`, `no-new-privileges`, read-only root
filesystems (exceptions: postgres, waf), `tmpfs` for scratch, internal networks for data, no published DB/Redis ports,
secrets as files, images scanned by Trivy in CI. Re-check with `docker inspect` after every Compose change.

## Container image patching (2026-11-19)

* OS packages: the backend image runs `apt-get upgrade` and the nginx image runs `apk upgrade --no-cache`, so each
  rebuild picks up current security fixes.
* The postgres image installs pgaudit over HTTPS apt (Debian and PGDG sources rewritten to `https://`). The base ships no
  ca-certificates, so the CA bundle is copied from a `python:3.12-slim` stage; Release files remain signed via Signed-By.
* pip is removed from the production backend venv (not needed at runtime, removes its CVE surface).
* nginx: nginx.org's package in `nginxinc/nginx-unprivileged:1.28-alpine` is replaced by Alpine's signed `nginx` package
  (`deploy/nginx/Dockerfile`). Reason: the base image still ships 1.28.2 and lags the fix for CVE-2026-42945. Revert to the
  base image's nginx once nginx-unprivileged ships >= 1.28.3. `nginx.conf` sets pid and temp paths under `/tmp`, so
  Alpine's different compiled-in paths do not matter.
* postgres: the upstream `gosu` binary is replaced by a `setpriv` wrapper (`deploy/postgres/gosu-setpriv.sh`). Reason: Go
  stdlib CVEs in gosu were reachable through the upstream `docker-entrypoint.sh`.
* Trivy DS-0002 (container runs as root) is an accepted exception for the postgres image (root only to install the TLS
  key, then drops to `postgres`). It is path-scoped in `.trivyignore.yaml`, so any local `trivy config` run needs
  `--ignorefile .trivyignore.yaml`.

## Monthly patching

First Tuesday after Patch Tuesday: apply OS updates, `docker compose build --pull`, review Trivy and Dependabot
results, deploy in the maintenance window, run the smoke test, record in the change log.
