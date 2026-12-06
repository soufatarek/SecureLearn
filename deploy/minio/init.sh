#!/bin/sh
# minio-init (WP7c, D44): runs once in the one-shot container. Creates the Object Lock bucket, default COMPLIANCE
# retention, lifecycle, quota and the least-privilege backup-writer user. Idempotent. Never echoes a secret.
set -eu
BUCKET=securelearn-backups
POLICY=securelearn-backup-writer
MC_HOST_warm="https://$(cat /run/secrets/minio_root_user):$(cat /run/secrets/minio_root_password)@minio:9000"
export MC_HOST_warm
MC="mc --config-dir /tmp/mc --quiet --no-color"

i=0
until $MC admin info warm >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -gt 60 ]; then echo "minio-init: MinIO not ready after 120 s" >&2; exit 1; fi
  sleep 2
done

# --with-lock enables versioning and Object Lock; an existing bucket without lock fails the retention step below.
$MC mb --ignore-existing --with-lock "warm/$BUCKET" >/dev/null
$MC retention set --default compliance 30d "warm/$BUCKET" >/dev/null
info="$($MC retention info --default "warm/$BUCKET" 2>&1)"
case "$info" in
  "Object locking 'COMPLIANCE' is configured for 30DAYS.") ;;
  *) echo "minio-init: default retention is not exactly COMPLIANCE 30 days: $info" >&2; exit 1 ;;
esac

# `ilm import` replaces the whole lifecycle configuration, so re-running is safe.
$MC ilm import "warm/$BUCKET" < /init/lifecycle.json >/dev/null
$MC quota set "warm/$BUCKET" --size "${WARM_QUOTA:-20GiB}" >/dev/null

# Backup-writer: PutObject, GetObject, ListBucket on the bucket only (no delete, no retention change, no admin).
$MC admin policy create warm "$POLICY" /init/backup-writer-policy.json >/dev/null
AK="$(cat /run/secrets/minio_backup_access_key)"
# Keys go to mc on stdin (it prompts for access key then secret key), so no secret is ever on a command line.
printf '%s\n%s\n' "$AK" "$(cat /run/secrets/minio_backup_secret_key)" | $MC admin user add warm >/dev/null
if ! $MC admin user info warm "$AK" --json 2>/dev/null | grep -q "\"$POLICY\""; then
  $MC admin policy attach warm "$POLICY" --user "$AK" >/dev/null
fi
echo "minio-init OK: bucket=$BUCKET mode=COMPLIANCE days=30"
