#!/usr/bin/env bash
# Weekly physical base backup (the starting point for point-in-time recovery together with the
# archived WAL). Streams a tar.gz of PGDATA straight into GPG; nothing unencrypted touches disk.
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"
ok=0   # any exit but the explicit success below records `failed` exactly once
trap '[ "$ok" = 1 ] || record_backup base failed' EXIT
ts="$(date -u +%Y%m%dT%H%M%SZ)"
out="$BACKUP_DIR/base/base-$ts.tar.gz.gpg"
dc exec -T postgres sh -c 'PGPASSWORD="$(cat /run/secrets/db_superuser_password)" pg_basebackup -U postgres -D - -Ft -X fetch -Z gzip:6 --checkpoint=fast' \
  | encrypt -o "$out.tmp"
gpg --list-packets "$out.tmp" >/dev/null 2>&1 || { rm -f "$out.tmp"; log "ERROR invalid base backup"; exit 1; }
mv "$out.tmp" "$out"
(cd "$(dirname "$out")" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256")
replicate "$out" "$out.sha256"
warm_rc=0
replicate_warm "$out" "$out.sha256" || warm_rc=$?   # D44: a warm failure fails the unit but never hides the local backup
"$(dirname "$0")/prune.sh"
ok=1
record_backup base ok "$(awk '{print $1}' "$out.sha256")"
log "base backup OK: $(basename "$out")"
exit "$warm_rc"
