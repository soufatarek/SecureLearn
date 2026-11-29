#!/usr/bin/env bash
# Every 5 minutes: encrypt archived WAL segments from the postgres `wal_archive` volume,
# store them under $BACKUP_DIR/wal, replicate, and remove them from the volume only after the
# encrypted copy is verified. Postgres itself only ever writes compressed WAL into the volume.
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"
files=$(dc exec -T postgres sh -c 'ls /wal-archive | grep "\.gz$" | sort' || true)
[ -n "$files" ] || exit 0
shipped=()
while IFS= read -r f; do
  case "$f" in *[!A-Za-z0-9._-]*|'') log "skipping unexpected file name"; continue;; esac
  out="$BACKUP_DIR/wal/$f.gpg"
  dc exec -T postgres cat "/wal-archive/$f" | encrypt -o "$out.tmp"
  gpg --list-packets "$out.tmp" >/dev/null 2>&1 || { rm -f "$out.tmp"; log "ERROR verifying $f"; exit 1; }
  mv "$out.tmp" "$out"
  shipped+=("$out")
  dc exec -T postgres rm -f "/wal-archive/$f"
done <<< "$files"
if [ "${#shipped[@]}" -gt 0 ]; then replicate "${shipped[@]}"; fi
log "shipped ${#shipped[@]} WAL segment(s)"
