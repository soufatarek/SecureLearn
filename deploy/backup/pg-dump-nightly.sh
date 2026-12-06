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
# Coursework files (the `uploads` volume: files/, clean/, quarantine/): a tar stream from the backend container,
# encrypted with the same AES256 pin, signed and checksummed like the dumps. tmp/ and orphans/ are left out. No size
# floor here: an empty volume legitimately compresses to almost nothing.
uploads="$BACKUP_DIR/dumps/uploads-$ts.tar.gpg"
dc exec -T backend sh -c 'cd /var/lib/securelearn/uploads && tar -cf - --exclude=./tmp --exclude=./orphans .'   | encrypt -o "$uploads.tmp"
gpg --list-packets -- "$uploads.tmp" >/dev/null 2>&1 || { log "ERROR $uploads is not a valid GPG file"; rm -f "$uploads.tmp"; exit 1; }
sign_file "$uploads.tmp" "$uploads"
mv "$uploads.tmp" "$uploads"
(cd "$(dirname "$uploads")" && sha256sum "$(basename "$uploads")" > "$(basename "$uploads").sha256")
replicate "$dump" "$dump.sha256" "$dump.sig" "$globals" "$globals.sha256" "$globals.sig"   "$uploads" "$uploads.sha256" "$uploads.sig"
# Immutable copy (D44). A warm-tier failure never hides a good local dump, but it fails the unit visibly (exit below).
warm_rc=0
replicate_warm "$dump" "$dump.sha256" "$dump.sig" "$globals" "$globals.sha256" "$globals.sig" "$uploads" "$uploads.sha256" "$uploads.sig" || warm_rc=$?
"$(dirname "$0")/prune.sh"
ok=1
record_backup dump ok "$(awk '{print $1}' "$dump.sha256")"
if [ "${WARM_TIER:-0}" = 1 ]; then
  if [ "$warm_rc" -eq 0 ]; then record_backup warm_copy ok "$(awk '{print $1}' "$dump.sha256")"; else record_backup warm_copy failed; fi
fi
log "nightly backup OK: $(basename "$dump")"
exit "$warm_rc"
