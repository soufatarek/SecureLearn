# shellcheck shell=bash
# Shared helpers for the backup scripts. Sourced, never executed.
set -Eeuo pipefail
umask 077
ENV_FILE="${BACKUP_ENV_FILE:-/etc/securelearn/backup.env}"
# shellcheck disable=SC1090
[ -r "$ENV_FILE" ] && . "$ENV_FILE"
: "${COMPOSE_DIR:?set COMPOSE_DIR in $ENV_FILE}" "${BACKUP_DIR:?}" "${GPG_RECIPIENT:?}"
COMPOSE_PROJECT="${COMPOSE_PROJECT:-securelearn}"
RETENTION_DAYS="${RETENTION_DAYS:-35}"
case "$RETENTION_DAYS" in ''|*[!0-9]*) echo "RETENTION_DAYS must be a number" >&2; exit 2;; esac
mkdir -p "$BACKUP_DIR"/dumps "$BACKUP_DIR"/base "$BACKUP_DIR"/wal
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }   # never log data or key material
dc() { (cd "$COMPOSE_DIR" && docker compose -p "$COMPOSE_PROJECT" "$@"); }
# record_backup KIND STATUS [SHA256]: write the outcome to the audit log (CISO dashboard, D38). A failure to record
# must never fail or mask the backup itself, so it only warns.
record_backup() {
  dc exec -T backend python manage.py record_backup_event --kind "$1" --status "$2" ${3:+--sha256 "$3"} >/dev/null \
    || log "WARNING could not record backup event"
}
# The symmetric cipher is pinned to AES-256 (SRS M09-02) instead of left to the recipient key's preferences.
# restore.sh refuses any backup whose DECRYPTION_INFO lines do not all report cipher 9 (AES256). (Digest algorithms
# only matter for signatures; sign_file below pins SHA512 there.)
encrypt() { gpg --batch --yes --trust-model always --cipher-algo AES256 --encrypt --recipient "$GPG_RECIPIENT" "$@"; }
# replicate FILE...: copy to the offline drive and the off-site target when configured.
replicate() {
  if [ -n "${OFFLINE_DIR:-}" ] && mountpoint -q "$OFFLINE_DIR"; then
    cp -p "$@" "$OFFLINE_DIR"/ && log "copied to offline drive"
  elif [ -n "${OFFLINE_DIR:-}" ]; then
    log "WARNING offline drive not mounted"
  fi
  if [ -n "${OFFSITE_RSYNC:-}" ]; then
    rsync -a --chmod=F600 -e "ssh -o BatchMode=yes" "$@" "$OFFSITE_RSYNC"/ && log "copied off site"
  fi
}
# replicate_warm FILE...: copy to the MinIO warm tier (Object Lock COMPLIANCE, D44) with the least-privilege
# backup-writer key, through the one-shot mc-backup container. WARM_TIER=1 enables it. Returns the upload status so
# the caller can fail the systemd unit without hiding a good local backup. The run is bounded: `timeout` (WARM_TIMEOUT
# seconds, default 3600, then SIGKILL after 60 s) and a named container that is force-removed if it had to be killed.
replicate_warm() {
  if [ "${WARM_TIER:-0}" != 1 ]; then log "warm tier disabled"; return 0; fi
  local rels=() f rc=0 name="mc-backup-$$"
  for f in "$@"; do rels+=("${f#"$BACKUP_DIR"/}"); done
  (cd "$COMPOSE_DIR" && timeout --kill-after=60 "${WARM_TIMEOUT:-3600}" docker compose -p "$COMPOSE_PROJECT" \
    run --rm -T --name "$name" -v "$BACKUP_DIR:/backup:ro" mc-backup put "${rels[@]}") || rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    log "ERROR warm tier upload timed out"
    docker rm -f "$name" >/dev/null 2>&1 || true
  fi
  if [ "$rc" -eq 0 ]; then log "copied to warm tier (object lock)"; else log "ERROR warm tier upload failed"; fi
  return "$rc"
}
# Backup signing (detached signatures on the dumps). BACKUP_SIGNING_KEY: fingerprint of the signing key whose
# PRIVATE half lives on the backup host (used by pg-dump-nightly.sh). BACKUP_SIGNER_FPR: the fingerprint restore.sh
# trusts (the restore host only needs the signing PUBLIC key). Each script requires only the one it uses.
BACKUP_SIGNING_KEY="${BACKUP_SIGNING_KEY:-}"
BACKUP_SIGNER_FPR="${BACKUP_SIGNER_FPR:-}"
# sign_file SRC [FINAL]: write the detached signature FINAL.sig over SRC (FINAL defaults to SRC; pass the final
# name when SRC is still a .tmp file). The signature carries the final file name as a notation so restore.sh can
# refuse a renamed older dump. SHA512 only. The key must have no passphrase (runs unattended).
sign_file() {
  local src="$1" final="${2:-$1}"
  : "${BACKUP_SIGNING_KEY:?set BACKUP_SIGNING_KEY (signing key fingerprint) in $ENV_FILE}"
  gpg --batch --yes --no-tty --local-user "$BACKUP_SIGNING_KEY" --digest-algo SHA512 \
    --sig-notation "backup-file@securelearn=$(basename -- "$final")" --detach-sign -o "$final.sig" -- "$src"
}
# verify_backup_sig FILE NAME: succeed (and log the signing date) only if FILE.sig is a single, good, current
# detached signature made by the key whose PRIMARY fingerprint is exactly BACKUP_SIGNER_FPR (SHA-256 or stronger),
# carrying the notation backup-file@securelearn=NAME. Expired or revoked keys/signatures, extra signatures and
# any other status are refused. Read FILE from a private copy, never from a path that can change under us.
verify_backup_sig() {
  local f="$1" name="$2" want out sigdate
  : "${BACKUP_SIGNER_FPR:?set BACKUP_SIGNER_FPR (trusted signing key fingerprint) in $ENV_FILE}"
  want="$(printf '%s' "$BACKUP_SIGNER_FPR" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
  case "$want" in *[!0-9A-F]*|'') echo "REFUSING: BACKUP_SIGNER_FPR is not a hex fingerprint" >&2; return 5 ;; esac
  case "${#want}" in 40|64) ;; *) echo "REFUSING: BACKUP_SIGNER_FPR must be 40 or 64 hex digits" >&2; return 5 ;; esac
  [ -r "$f.sig" ] || { echo "REFUSING: missing signature for $name" >&2; return 5; }
  out="$(gpg --batch --no-tty --status-fd 1 --verify -- "$f.sig" "$f" 2>/dev/null)" \
    || { echo "REFUSING: signature on $name does not verify" >&2; return 5; }
  # VALIDSIG <fpr> <date> <ts> <exp> <ver> <rsv> <pk-algo> <hash-algo> <class> <primary-fpr>
  # (awk fields: $3 fpr, $4 date, $10 hash-algo 8/9/10 = SHA256/384/512, $11 class 00, $12 primary-fpr)
  sigdate="$(printf '%s\n' "$out" | awk -v want="$want" -v name="$name" '
    $1 != "[GNUPG:]" { next }
    $2 == "NEWSIG"  { n++ }
    $2 == "GOODSIG" { g++ }
    $2 == "VALIDSIG" { v++; d = $4
      if (toupper($12) != want || $11 != "00" || ($10 != 8 && $10 != 9 && $10 != 10)) bad = 1 }
    $2 ~ /^(BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|NO_PUBKEY|FAILURE)$/ { bad = 1 }
    $2 == "NOTATION_NAME" { cur = ($3 == "backup-file@securelearn") }
    $2 == "NOTATION_DATA" { if (cur) { nn++; if ($3 != name) bad = 1 } cur = 0 }
    END { if (n == 1 && g == 1 && v == 1 && nn == 1 && !bad) { print d; exit 0 } exit 1 }')" \
    || { echo "REFUSING: $name is not validly signed by the trusted backup signing key for this file" >&2; return 5; }
  log "signature OK for $name (signed $sigdate)"
}
