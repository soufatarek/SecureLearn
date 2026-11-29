#!/usr/bin/env bash
# Applies the repo's host hardening files on Ubuntu 24.04. Idempotent; run as root; review first.
# Full CIS Level 1 coverage and exceptions: docs/ops/hardening.md
set -Eeuo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"

apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ufw fail2ban unattended-upgrades apparmor apparmor-utils auditd wireguard cryptsetup gnupg rsync

install -m 0644 "$here/99-securelearn-sysctl.conf" /etc/sysctl.d/99-securelearn.conf
sysctl --system >/dev/null

getent group securelearn-admins >/dev/null || groupadd --system securelearn-admins
install -m 0644 "$here/sshd_config.d/99-securelearn.conf" /etc/ssh/sshd_config.d/99-securelearn.conf
sshd -t && systemctl reload ssh

install -m 0644 "$here/fail2ban/jail.local" /etc/fail2ban/jail.local
install -m 0644 "$here/fail2ban/filter.d/securelearn-auth.conf" /etc/fail2ban/filter.d/securelearn-auth.conf
systemctl enable --now fail2ban && systemctl restart fail2ban

# Automatic security updates (monthly patch window: docs/ops/hardening.md)
cat > /etc/apt/apt.conf.d/20auto-upgrades <<APT
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
APT
systemctl enable --now unattended-upgrades apparmor auditd

echo "Next: set ADMIN_VPN_CIDR and run deploy/hardening/ufw.sh, then egress-allowlist.sh (docs/ops/hardening.md)."
