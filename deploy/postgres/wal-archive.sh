#!/bin/sh
# archive_command target: archive_command = '/usr/local/bin/wal-archive.sh %p %f'
# Compresses the WAL segment into /wal-archive (a dedicated volume). The host job
# deploy/backup/wal-ship.sh encrypts each segment with GPG and moves it off the volume.
# Never overwrites an existing file; returns non-zero on any failure so Postgres retries.
set -eu
src="$1"; name="$2"; dest="/wal-archive/$name.gz"
[ -f "$dest" ] && exit 0
gzip -c "$src" > "$dest.tmp"
mv "$dest.tmp" "$dest"
