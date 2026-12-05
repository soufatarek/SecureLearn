#!/usr/bin/env bash
# Fetch a backup (REL, REL.sig, REL.sha256) from the MinIO warm tier into DESTDIR, then compare the hash explicitly.
#   fetch-warm.sh dumps/securelearn-20261211T020000Z.dump.gpg /srv/restore
#   fetch-warm.sh --version-id <uuid> dumps/securelearn-....dump.gpg /srv/restore   # an older version of that name
#   fetch-warm.sh --list dumps/securelearn-....dump.gpg                             # list versions (pick the id)
# --version-id applies to the dump only. The GPG signature is verified by restore.sh as usual.
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"
usage() { echo "usage: fetch-warm.sh [--version-id ID] REL DESTDIR | --list REL" >&2; exit 2; }
if [ "${1:-}" = "--list" ]; then
  [ $# -eq 2 ] || usage
  dc run --rm -T mc-backup versions "$2"
  exit 0
fi
vid=()
if [ "${1:-}" = "--version-id" ]; then
  [ $# -eq 4 ] || usage
  vid=(--version-id "$2"); shift 2
fi
[ $# -eq 2 ] || usage
rel="$1"; dest="$2"
[ -d "$dest" ] || { echo "fetch-warm.sh: $dest is not a directory" >&2; exit 2; }
mnt="$(cd "$dest" && { pwd -W 2>/dev/null || pwd; })"   # pwd -W: Windows path for Docker Desktop under Git Bash
dc run --rm -T -v "$mnt:/restore" mc-backup get ${vid[@]+"${vid[@]}"} "$rel"
f="$dest/$(basename "$rel")"
want="$(awk 'NR==1 {print $1}' "$f.sha256")"
got="$(sha256sum -- "$f" | awk '{print $1}')"
case "$want" in *[!0-9a-f]*|'') echo "REFUSING: $f.sha256 does not hold a sha256" >&2; exit 5 ;; esac
[ "${#want}" -eq 64 ] && [ "$want" = "$got" ] || { echo "REFUSING: checksum of $(basename "$rel") does not match its .sha256" >&2; exit 5; }
log "fetched $(basename "$rel") from the warm tier, sha256 matches"
