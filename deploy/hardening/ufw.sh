#!/usr/bin/env bash
# UFW baseline for the SecureLearn host (Ubuntu 24.04). Run once as root, then review `ufw status verbose`.
# Policy: deny all inbound, allow SSH only from the WireGuard admin subnet, no public web ports
# (traffic arrives through the outbound-only Cloudflare Tunnel). Outbound is default-deny with an
# allow-list (see egress-allowlist.sh for container egress).
set -Eeuo pipefail
ADMIN_VPN_CIDR="${ADMIN_VPN_CIDR:-10.8.0.0/24}"      # WireGuard subnet
SSH_PORT="${SSH_PORT:-22}"
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
case "$ADMIN_VPN_CIDR" in *[!0-9./]*) echo "bad ADMIN_VPN_CIDR" >&2; exit 2;; esac

ufw --force reset
ufw default deny incoming
ufw default deny outgoing
ufw default deny routed          # Docker publishes via the DOCKER-USER chain; see egress-allowlist.sh

ufw allow in on wg0 to any port "$SSH_PORT" proto tcp from "$ADMIN_VPN_CIDR" comment 'SSH from admin VPN only'
ufw allow in on wg0 to any port 51820 proto udp comment 'WireGuard (also allow on the WAN interface if the VPN endpoint is here)'
ufw limit in on wg0 to any port "$SSH_PORT" proto tcp comment 'rate-limit SSH'

# Outbound allow-list for the host itself
ufw allow out 53 comment 'DNS'
ufw allow out 123/udp comment 'NTP'
ufw allow out 80,443/tcp comment 'apt, Docker registry, Cloudflare Tunnel (443/7844)'
ufw allow out 7844 comment 'cloudflared tunnel (QUIC/HTTP2)'
ufw allow out 51820/udp comment 'WireGuard'
ufw allow out 1514/tcp comment 'Wazuh agent -> manager'
ufw allow out 1515/tcp comment 'Wazuh enrolment'
ufw logging medium
ufw --force enable
ufw status verbose
