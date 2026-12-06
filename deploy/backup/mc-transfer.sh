#!/bin/sh
# Runs inside the `mc-backup` container (WP7c): copies backup files to and from the MinIO warm tier with the
# least-privilege backup-writer key. Never echoes a secret.
#   mc-transfer.sh put REL...                    REL = dumps/<file> or base/<file> under /backup (read-only mount)
#   mc-transfer.sh get [--version-id ID] REL     copies REL, REL.sig and REL.sha256 into /restore (ID applies to REL only)
#   mc-transfer.sh versions REL                  lists the versions of REL (use it to pick an ID for `get`)
# Exit: 2 bad usage or path, 3 the warm tier is not enforcing COMPLIANCE >= 30 days.
# SECRETS_DIR, BACKUP_ROOT and RESTORE_ROOT default to the container paths; tests override them.
set -eu
BUCKET=securelearn-backups
SECRETS_DIR="${SECRETS_DIR:-/run/secrets}"
BACKUP_ROOT="${BACKUP_ROOT:-/backup}"
RESTORE_ROOT="${RESTORE_ROOT:-/restore}"
usage() { echo "usage: mc-transfer.sh put REL... | get [--version-id ID] REL | versions REL" >&2; exit 2; }
refuse() { echo "mc-transfer.sh: refusing path '$1'" >&2; exit 2; }

# check_rel REL: dumps/<name> or base/<name>, name made of [A-Za-z0-9._-] only (a newline or space fails the class).
check_rel() {
  case "$1" in
    *[!A-Za-z0-9._/-]*) refuse "$1" ;;
    dumps/*|base/*) ;;
    *) refuse "$1" ;;
  esac
  name="${1#*/}"
  case "$name" in
    ''|.|*/*|*..*) refuse "$1" ;;
  esac
}

[ $# -ge 2 ] || usage
CMD="$1"; shift
VID=""
if [ "$CMD" = get ] && [ "$1" = "--version-id" ]; then
  [ $# -eq 3 ] || usage
  VID="$2"; shift 2
  # MinIO version ids are UUIDs (36 characters of lower-case hex and dashes).
  case "$VID" in *[!0-9a-f-]*) echo "mc-transfer.sh: bad version id" >&2; exit 2 ;; esac
  [ "${#VID}" -eq 36 ] || { echo "mc-transfer.sh: bad version id" >&2; exit 2; }
fi
case "$CMD" in
  put) ;;
  get) [ $# -ge 1 ] || usage; [ -z "$VID" ] || [ $# -eq 1 ] || usage ;;
  versions) [ $# -eq 1 ] || usage ;;
  *) usage ;;
esac
for rel in "$@"; do check_rel "$rel"; done

MC_HOST_warm="https://$(cat "$SECRETS_DIR/minio_backup_access_key"):$(cat "$SECRETS_DIR/minio_backup_secret_key")@minio:9000"
export MC_HOST_warm
MC="mc --config-dir /tmp/mc --quiet --no-color"
case "$CMD" in
  put)
    # The bucket default must still be COMPLIANCE for at least 30 days. A root credential could shorten it for future
    # objects, so refuse before uploading anything.
    dflt="$($MC retention info --default "warm/$BUCKET" 2>&1)" || dflt=""
    case "$dflt" in
      "Object locking 'COMPLIANCE' is configured for "*DAYS.)
        days="${dflt#"Object locking 'COMPLIANCE' is configured for "}"; days="${days%DAYS.}"
        case "$days" in ''|*[!0-9]*) echo "mc-transfer.sh: cannot read the default retention" >&2; exit 3 ;; esac
        [ "$days" -ge 30 ] || { echo "mc-transfer.sh: bucket default retention is ${days} days (< 30)" >&2; exit 3; } ;;
      "Object locking 'COMPLIANCE' is configured for "*YEARS.) ;;
      *) echo "mc-transfer.sh: bucket default retention is not COMPLIANCE >= 30 days" >&2; exit 3 ;;
    esac
    # Also require each object's own lock to end at least 29 days ahead (ISO timestamps compare as text).
    min_until="$(date -u -d "@$(( $(date +%s) + 29 * 86400 ))" +%Y-%m-%dT%H:%M:%S)"
    for rel in "$@"; do
      $MC cp "$BACKUP_ROOT/$rel" "warm/$BUCKET/$rel" >/dev/null
      info="$($MC retention info --json "warm/$BUCKET/$rel")"
      printf '%s' "$info" | grep -q '"mode":"COMPLIANCE"' \
        || { echo "mc-transfer.sh: $rel is not under COMPLIANCE retention" >&2; exit 3; }
      until="$(printf '%s' "$info" | sed -n 's/.*"until":"\([0-9T:-]*\).*/\1/p')"
      [ -n "$until" ] && [ "$until" != "$min_until" ] && [ "$(printf '%s\n%s\n' "$min_until" "$until" | sort | tail -n 1)" = "$until" ] \
        || { echo "mc-transfer.sh: $rel lock ends too soon (${until:-unknown}); default retention was changed?" >&2; exit 3; }
    done ;;
  get)
    for rel in "$@"; do
      if [ -n "$VID" ]; then
        $MC cp --version-id "$VID" "warm/$BUCKET/$rel" "$RESTORE_ROOT/$(basename "$rel")" >/dev/null
      else
        $MC cp "warm/$BUCKET/$rel" "$RESTORE_ROOT/$(basename "$rel")" >/dev/null
      fi
      for f in "$rel.sig" "$rel.sha256"; do
        $MC cp "warm/$BUCKET/$f" "$RESTORE_ROOT/$(basename "$f")" >/dev/null
      done
    done ;;
  versions)
    $MC ls --versions "warm/$BUCKET/$1" ;;
esac
