#!/usr/bin/env bash
# Egress allow-list for the backend/worker containers (design: "no user-supplied URL fetching,
# egress allow-list, metadata IP blocked"). Installs rules in the DOCKER-USER chain, which Docker
# evaluates before its own forwarding rules, for traffic leaving the `egress` bridge network.
#
#   sudo EGRESS_SUBNET=$(docker network inspect securelearn_egress -f '{{(index .IPAM.Config 0).Subnet}}') \
#        ./egress-allowlist.sh apply
#
# EGRESS_SUBNET may list several comma-separated subnets: the `egress` network and the ClamAV signature-update
# network (securelearn_clamav_updates). Both share one chain, so the clamav-updates network gets the same
# destinations as egress (database.clamav.net is the only one it needs):
#   EGRESS_SUBNET=$(for n in egress clamav_updates; do docker network inspect securelearn_$n -f '{{(index .IPAM.Config 0).Subnet}}'; done | paste -sd,)
#
# Allowed destinations (resolved at apply time; re-run from cron/systemd timer every hour):
#   - api.pwnedpasswords.com:443        HIBP k-anonymity range API
#   - challenges.cloudflare.com:443     Turnstile siteverify
#   - database.clamav.net:443           ClamAV signature updates (freshclam in the clamav container)
#   - the SMTP relay in SMTP_HOST:SMTP_PORT (default 587)
#   - DNS to the host resolver only
# Everything else from that subnet is dropped and logged; link-local/metadata 169.254.0.0/16 is
# always dropped first.
set -Eeuo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
SUBNETS="${EGRESS_SUBNET:?set EGRESS_SUBNET}"
SMTP_HOST="${SMTP_HOST:-}"
SMTP_PORT="${SMTP_PORT:-587}"
CHAIN=SL-EGRESS
case "$SUBNETS" in *[!0-9./,]*) echo "bad subnet" >&2; exit 2;; esac
SUBNET_LIST="${SUBNETS//,/ }"

resolve() { getent ahostsv4 "$1" | awk '{print $1}' | sort -u; }

flush() {
  for subnet in $SUBNET_LIST; do iptables -D DOCKER-USER -s "$subnet" -j "$CHAIN" 2>/dev/null || true; done
  iptables -F "$CHAIN" 2>/dev/null || true
  iptables -X "$CHAIN" 2>/dev/null || true
}

apply() {
  flush
  iptables -N "$CHAIN"
  iptables -A "$CHAIN" -d 169.254.0.0/16 -j DROP                     # cloud metadata / link-local
  iptables -A "$CHAIN" -d 10.0.0.0/8 -j DROP                         # no pivoting into the LAN
  iptables -A "$CHAIN" -d 172.16.0.0/12 -j DROP
  iptables -A "$CHAIN" -d 192.168.0.0/16 -j DROP
  iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  for host in api.pwnedpasswords.com challenges.cloudflare.com database.clamav.net; do
    for ip in $(resolve "$host"); do iptables -A "$CHAIN" -d "$ip" -p tcp --dport 443 -j ACCEPT; done
  done
  if [ -n "$SMTP_HOST" ]; then
    for ip in $(resolve "$SMTP_HOST"); do iptables -A "$CHAIN" -d "$ip" -p tcp --dport "$SMTP_PORT" -j ACCEPT; done
  fi
  iptables -A "$CHAIN" -m limit --limit 5/min -j LOG --log-prefix "sl-egress-drop: " --log-level 4
  iptables -A "$CHAIN" -j DROP
  for subnet in $SUBNET_LIST; do iptables -I DOCKER-USER -s "$subnet" -j "$CHAIN"; done
  echo "egress allow-list applied for $SUBNET_LIST"
}

case "${1:-}" in
  apply) apply ;;
  remove) flush; echo "egress allow-list removed" ;;
  *) echo "usage: $0 apply|remove" >&2; exit 2 ;;
esac
