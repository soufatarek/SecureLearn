#!/usr/bin/env bash
# Restore a nightly dump into a SCRATCH database and verify it (the per-term restore test), or
# into a fresh production database. See docs/ops/backup-restore.md.
#   restore.sh DUMP.gpg                      -> scratch DB "securelearn_restore_test", verified, then dropped
#   restore.sh DUMP.gpg --keep               -> same, keep the scratch DB for inspection
#   restore.sh DUMP.gpg --production-empty   -> restore into the (empty) "securelearn" database
# Needs the PRIVATE backup key in the invoking user's GPG keyring (offline key, restore host only).
# Also needs DUMP.gpg.sig and the signing PUBLIC key imported, with BACKUP_SIGNER_FPR set to its fingerprint.
#
# Privilege model: the dump is restored with --role=lms_migrate, so every object it creates is owned by
# lms_migrate. --role is only SET ROLE on a postgres session, so it is NOT a boundary against a forged dump
# (RESET ROLE would regain superuser). That is why the dump signature is verified first: a forged dump is refused
# unless the backup signing key itself is compromised. Extensions are the exception (CREATE EXTENSION
# pgaudit needs superuser), so they are created here as postgres, BY NAME from the RESTORE_EXTENSIONS
# allowlist (never from SQL text inside the dump), and their EXTENSION / COMMENT ON EXTENSION entries are
# filtered out of the pg_restore table of contents (-L). A dump containing any other extension is refused.
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"
RESTORE_EXTENSIONS="${RESTORE_EXTENSIONS:-pgaudit}"
dump="${1:?usage: restore.sh DUMP.gpg [--keep|--production-empty]}"
mode="${2:-scratch}"
[ -r "$dump" ] || { echo "cannot read $dump" >&2; exit 2; }
orig="$dump"
# Copy the dump and its signature ONCE into a private directory and read only the copy from here on, so the file
# that is verified is the file that is decrypted (no swap between check and use). Needs temp space for one dump.
work=""; toc=""; toc_restore=""
# The filtered TOC (object names only) goes to /tmp/$ctoc inside the postgres container. Only the bare name
# is passed as an argument, because Git Bash on Windows rewrites arguments that start with "/".
ctoc="securelearn-restore-$$.list"
ok=0; track=0   # track=1 in scratch (restore-test) mode; ok=1 only after verification finished (D38)
cleanup() {
  if [ "$track" = 1 ] && [ "$ok" != 1 ]; then record_backup restore_test failed; fi
  [ -z "$work" ] || rm -rf "$work"
  [ -z "$toc" ] && return 0   # refused before pass 1: nothing was created in the container
  rm -f "$toc" "$toc_restore"
  dc exec -T postgres sh -c 'rm -f "/tmp/$1"' sh "$ctoc" >/dev/null 2>&1 || true
}
trap cleanup EXIT
work="$(mktemp -d)"
[ -r "$orig.sig" ] || { echo "REFUSING: missing signature for $(basename -- "$orig")" >&2; exit 5; }
cp -- "$orig" "$work/dump.gpg" && cp -- "$orig.sig" "$work/dump.gpg.sig"
dump="$work/dump.gpg"
# Before decrypting anything: the detached signature must be by the trusted signing key and bind this file name
# (exit 5 otherwise). The signature supersedes the optional .sha256 file, which is therefore not used.
verify_backup_sig "$dump" "$(basename -- "$orig")" || exit 5
case "$mode" in
  --production-empty) db=securelearn ;;
  scratch|--keep) db=securelearn_restore_test; track=1 ;;
  *) echo "unknown mode" >&2; exit 2 ;;
esac
psql_in() {
  dc exec -T postgres sh -c 'PGPASSWORD="$(cat /run/secrets/db_superuser_password)" exec psql -v ON_ERROR_STOP=1 -U postgres "$@"' sh "$@"
}

# Pass 1 (before touching any database): decrypt and read the table of contents. The container side drains
# stdin after "pg_restore -l" so gpg always reaches the end of the file and checks its integrity (MDC).
toc="$(mktemp)"; toc_restore="$(mktemp)"
# --status-fd 2 puts machine-readable status lines (no data, no key material) on stderr; they are captured so the
# cipher can be checked. The dump is the private copy made above, so pass 2 below reads the very same bytes.
gpg_status="$work/gpg.status"
gpg_rc=0
gpg --batch --status-fd 2 --decrypt -- "$dump" 2>"$gpg_status" | dc exec -T postgres sh -c 'pg_restore -l && cat >/dev/null' > "$toc" || gpg_rc=$?
# gpg's own diagnostics (everything that is not a [GNUPG:] status line: missing key, bad passphrase, corrupt file)
# are shown on failure; they hold key ids and messages, never data.
if [ "$gpg_rc" -ne 0 ]; then
  echo "REFUSING: decrypting $(basename -- "$orig") failed (exit $gpg_rc)" >&2
  grep -v '^\[GNUPG:\]' "$gpg_status" >&2 || true
  exit 1
fi
# M09-02: only AES-256 backups are restored. "[GNUPG:] DECRYPTION_INFO <mdc> <cipher>": cipher 9 = AES256 (this
# matches both the CFB+MDC and the AEAD forms). At least one such line must exist and EVERY one must be cipher 9.
# Nothing has touched a database yet, so refusing here is safe.
info_total="$(grep -c '^\[GNUPG:\] DECRYPTION_INFO ' "$gpg_status" || true)"
info_aes="$(grep -Ec '^\[GNUPG:\] DECRYPTION_INFO [0-9]+ 9( |$)' "$gpg_status" || true)"
if [ "${info_total:-0}" -lt 1 ] || [ "$info_total" != "$info_aes" ]; then
  echo "REFUSING: $(basename -- "$orig") was not encrypted with AES256 only (DECRYPTION_INFO lines: $info_total, AES256: $info_aes)" >&2
  grep -v '^\[GNUPG:\]' "$gpg_status" >&2 || true
  exit 1
fi
log "cipher check OK: AES256"
# TOC lines: "2; 3079 16391 EXTENSION - pgaudit" and "3857; 0 0 COMMENT - EXTENSION pgaudit".
exts="$(awk '$4 == "EXTENSION" { print $6 }' "$toc")"
for e in $exts; do
  case " $RESTORE_EXTENSIONS " in
    *" $e "*) ;;
    *) echo "REFUSING: dump contains extension '$e' which is not in RESTORE_EXTENSIONS ($RESTORE_EXTENSIONS)" >&2; exit 4 ;;
  esac
  case "$e" in ''|*[!a-z0-9_]*) echo "REFUSING: invalid extension name '$e'" >&2; exit 4 ;; esac
done
awk '!($4 == "EXTENSION" || ($4 == "COMMENT" && $5 == "-" && $6 == "EXTENSION"))' "$toc" > "$toc_restore"
log "TOC: $(grep -c '^[0-9]' "$toc") entries, extensions created as superuser: ${exts:-none}"

if [ "$db" != securelearn ]; then
  psql_in -d postgres -c "DROP DATABASE IF EXISTS $db" -c "CREATE DATABASE $db OWNER lms_migrate"
else
  n=$(psql_in -d securelearn -Atc "select count(*) from information_schema.tables where table_schema='public'")
  [ "$n" = 0 ] || { echo "REFUSING: database securelearn is not empty ($n tables). Create a fresh volume first." >&2; exit 3; }
fi
for e in $exts; do psql_in -d "$db" -c "CREATE EXTENSION IF NOT EXISTS $e"; done

# Pass 2: restore everything except the extension entries, as lms_migrate.
dc exec -T postgres sh -c 'umask 077; cat > "/tmp/$1"' sh "$ctoc" < "$toc_restore"
gpg --batch --decrypt -- "$dump" \
  | dc exec -T postgres sh -c "PGPASSWORD=\"\$(cat /run/secrets/db_superuser_password)\" pg_restore -U postgres -d $db --no-owner --role=lms_migrate --exit-on-error -L /tmp/$ctoc && cat >/dev/null"
log "restored into $db; verifying row counts"
psql_in -d "$db" -Atc "select 'users', count(*) from users union all select 'audit_logs', count(*) from audit_logs union all select 'grades', count(*) from grades;"
if [ "$db" = securelearn ]; then
  dc exec -T backend python manage.py verify_audit_chain
else
  log "scratch restore: compare these counts with production; run verify_audit_chain against $db (see runbook)"
fi
if [ "$db" != securelearn ] && [ "$mode" != "--keep" ]; then
  psql_in -d postgres -c "DROP DATABASE $db"
  log "scratch database dropped"
fi
# The per-term restore test (scratch database, verification passed) is what the dashboard tracks (D38); any earlier
# exit in scratch mode is recorded as failed by cleanup().
if [ "$track" = 1 ]; then ok=1; record_backup restore_test ok; fi
log "restore verification finished"
