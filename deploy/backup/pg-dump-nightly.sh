#!/usr/bin/env bash
# Nightly logical backup: pg_dump (custom format) + globals (roles), GPG public-key encrypted,
# checksummed, signed (detached .sig), replicated, then pruned (35 days). Run by securelearn-backup.timer as root.
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"
: "${BACKUP_SIGNING_KEY:?set BACKUP_SIGNING_KEY (signing key fingerprint) in $ENV_FILE}"
# Any exit that is not the explicit success below records `failed` exactly once (an ERR trap would also fire
# inside subshells and pipelines under set -E and could record twice).
ok=0
trap '[ "$ok" = 1 ] || record_backup dump failed' EXIT
ts="$(date -u +%Y%m%dT%H%M%SZ)"
dump="$BACKUP_DIR/dumps/securelearn-$ts.dump.gpg"
globals="$BACKUP_DIR/dumps/globals-$ts.sql.gpg"
# The password is read inside the container from its Docker secret; it never appears on the host.
dc exec -T postgres sh -c 'PGPASSWORD="$(cat /run/secrets/db_superuser_password)" pg_dump -U postgres -d securelearn -Fc' \
  | encrypt -o "$dump.tmp"
dc exec -T postgres sh -c 'PGPASSWORD="$(cat /run/secrets/db_superuser_password)" pg_dumpall -U postgres --globals-only' \
  | encrypt -o "$globals.tmp"
for f in "$dump" "$globals"; do
  gpg --list-packets -- "$f.tmp" >/dev/null 2>&1 || { log "ERROR $f is not a valid GPG file"; rm -f "$f.tmp"; exit 1; }
  [ "$(stat -c %s "$f.tmp")" -gt 1024 ] || { log "ERROR $f suspiciously small"; rm -f "$f.tmp"; exit 1; }
  sign_file "$f.tmp" "$f"   # signature (named for the final file) exists before the dump appears under its final name
  mv "$f.tmp" "$f"
  (cd "$(dirname "$f")" && sha256sum "$(basename "$f")" > "$(basename "$f").sha256")
done
replicate "$dump" "$dump.sha256" "$dump.sig" "$globals" "$globals.sha256" "$globals.sig"
"$(dirname "$0")/prune.sh"
ok=1
record_backup dump ok "$(awk '{print $1}' "$dump.sha256")"
log "nightly backup OK: $(basename "$dump")"
