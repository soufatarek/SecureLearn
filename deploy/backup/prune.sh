#!/usr/bin/env bash
# Retention: delete encrypted backups (and their .sha256/.sig), base backups and WAL older than RETENTION_DAYS (default 35),
# locally and on the offline drive. The off-site target prunes with its own policy (same window).
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"
dirs=("$BACKUP_DIR/dumps" "$BACKUP_DIR/base" "$BACKUP_DIR/wal")
[ -n "${OFFLINE_DIR:-}" ] && dirs+=("$OFFLINE_DIR")
for d in "${dirs[@]}"; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 1 -type f \( -name '*.gpg' -o -name '*.sha256' -o -name '*.sig' \) -mtime +"$RETENTION_DAYS" -print -delete \
    | while read -r f; do log "pruned $(basename "$f")"; done
done
