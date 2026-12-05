# Backup and restore runbook

Objectives: RPO 5 minutes (WAL shipping), RTO 4 hours. Retention **35 days**. Every copy is encrypted before it
leaves the database host's memory (GPG public-key encryption; the private key is held offline by two named
custodians, so a compromised server cannot read its own backups).

**Cipher pin (SRS M09-02).** `encrypt()` in `deploy/backup/common.sh` passes `--cipher-algo AES256`,
so backups are AES-256 whatever the recipient key's preferences say. `restore.sh` re-checks this on the way back: it
decrypts with `--status-fd 2`, captures the status lines, and refuses (exit 1, before any database is touched) unless
at least one `[GNUPG:] DECRYPTION_INFO <mdc> 9` line is present and every such line is cipher 9 (9 = AES256; the same
line shape covers CFB+MDC and AEAD). If gpg itself fails, its non-status messages (missing key, bad file) are printed. A backup made
with another cipher (for example by an old script) must be re-encrypted from its source, not restored. Evidence:
`docs/evidence/2026-12-05-backup-aes256.md`.

## What runs

| Job | Script / unit | Schedule | Produces |
|---|---|---|---|
| Nightly logical dump | `deploy/backup/pg-dump-nightly.sh` / `securelearn-backup.timer` | 02:15 daily | `dumps/securelearn-<ts>.dump.gpg` (+ globals, roles) and `dumps/uploads-<ts>.tar.gpg` (coursework files), each with `.sha256` and a detached signature `.sig` |
| Weekly base backup | `deploy/backup/base-backup.sh` / `securelearn-basebackup.timer` | Sun 03:30 | `base/base-<ts>.tar.gz.gpg` (PITR starting point) |
| WAL archiving | postgres `archive_command` -> `wal_archive` volume; `deploy/backup/wal-ship.sh` / `securelearn-wal-ship.timer` | every 5 min (and `archive_timeout=300`) | `wal/<segment>.gz.gpg` |
| Retention | `deploy/backup/prune.sh` (called by the jobs) | with each job | deletes anything older than 35 days locally and on the offline drive (the warm tier expires its own objects after 35 days, none earlier than the 30-day lock) |

Copies: local LUKS disk (`BACKUP_DIR`), the **MinIO warm tier** (Object Lock COMPLIANCE 30 days, `WARM_TIER=1`; see Storage tiers
below), the **offline drive** (`OFFLINE_DIR`, rotated weekly, stored in a locked room) and **off-site** (`OFFSITE_RSYNC`, SSH key
restricted to the backup path; prune there with the same 35-day policy). The warm tier receives the nightly set and the weekly base
backup, not WAL.

## Install

```sh
install -d -m 0700 /etc/securelearn /srv/backups/securelearn
cp deploy/backup/backup.env.example /etc/securelearn/backup.env && chmod 600 /etc/securelearn/backup.env
gpg --import backup-ops-public.asc            # PUBLIC key only. The private key never touches this host.
gpg --batch --passphrase "" --quick-generate-key securelearn-backup-signing ed25519 sign never   # SIGNING key
gpg --list-keys --with-colons securelearn-backup-signing | awk -F: '$1=="fpr"{print $10; exit}'    # -> BACKUP_SIGNING_KEY
gpg --armor --export securelearn-backup-signing > backup-signing-public.asc                        # carry to the restore host
cp deploy/backup/systemd/* /etc/systemd/system/ && systemctl daemon-reload
systemctl enable --now securelearn-backup.timer securelearn-basebackup.timer securelearn-wal-ship.timer
```

**Backup signing.** The signing key is a different key from the encryption key. Its private half lives only on the
backup host (no passphrase, so the timer can run unattended; the host is LUKS-encrypted and root-only) and set its
fingerprint as `BACKUP_SIGNING_KEY` in `backup.env`. The nightly job writes `<dump>.gpg.sig` (detached signature) next
to each dump and globals file, replicates the `.sig` files, and `prune.sh` deletes them with their dump. The restore
host needs only the signing **public** key (`gpg --import backup-signing-public.asc`) and `BACKUP_SIGNER_FPR` set to
the same fingerprint, confirmed out of band. Revoked or expired signing keys are
refused. After a compromise of the signing key: revoke it, generate a new one, and re-sign (with `sign_file FILE`, so
the file-name notation is present; a plain `gpg --detach-sign` is refused) only dumps whose sha256 matches the
pre-compromise offline copies. On the restore host, import the new public key and set `BACKUP_SIGNER_FPR` to the new
fingerprint, confirmed out of band. Base backups and WAL segments are still unsigned (follow-up, MEDIUM: a
forged base backup could plant `postgresql.auto.conf`), so treat them as trusted only from the backup host.

Monitoring: alert (Wazuh/Loki) when no `nightly backup OK` line appears within 26 hours, when the `wal_archive`
volume grows (shipping stalled), or when `pg_stat_archiver.failed_count` increases. **Disk usage (warm tier):** alert when the
Docker data disk is above 80% used, and check `mc quota info` / `mc du warm/securelearn-backups` (through the root admin
command below) in the monthly ops check: the bucket quota is a hard stop, and once it is full every upload fails (the nightly
unit fails and the dashboard "Immutable copy" line turns red) while locked objects cannot be deleted to make room.

## Storage tiers (SRS M09-01, M09-02, decision D44)

| Tier | What lives there | Retention | Who can delete |
|---|---|---|---|
| **Hot** | PostgreSQL `pgdata` and the `uploads` volume on the local array (live PII, grades, coursework; on-prem per M07-03) | live data | the application (erasure anonymises rows, M07-04) |
| **Warm** | MinIO bucket `securelearn-backups` (on-prem, single node, internal `storage` network only, no published port, console off, TLS with the internal CA). Each nightly dump, globals file and uploads tar and each weekly base backup, with `.sha256` and `.sig`. **Object Lock COMPLIANCE, 30 days**, lifecycle expiry after 35 days | 30 days locked, expired at 35 | **nobody** inside the 30 days: not the backup writer (no delete, no retention change), and not the MinIO root credential (COMPLIANCE mode) |
| **Cold** | the rotated offline drive (weekly, locked room) and the off-site rsync copy | 35 days (`prune.sh`) | backup operators (physical custody) |
| **Cloud / static** | lecture video is embedded from YouTube or Vimeo (cloud-hosted, allow-listed); the SPA assets are served `immutable` and cached at Cloudflare's edge. **No PII and no backup goes to a public cloud** (M07-03) | per provider | provider |

What the warm tier does **not** do: it is WORM enforced by the MinIO API on the same host. Host root can still delete the
volume or change the clock, so the offline drive is the last line against ransomware (production: put MinIO on a separate
storage node with separate admin credentials; the compose service moves unchanged). WAL segments are not copied to the warm tier, so the immutable copy has
RPO 24 hours (nightly). Point-in-time recovery (RPO 5 minutes) uses the local, offline and off-site copies. A holder of the
backup-writer key can write a **new version** of an existing object name (versioning is on), which hides the old version
from a plain `get` but cannot remove it: list the versions with `deploy/backup/fetch-warm.sh --list dumps/<file>` and restore an
older one with `deploy/backup/fetch-warm.sh --version-id <uuid> dumps/<file> /srv/restore` if the latest looks wrong (the version
id applies to the dump only; `restore.sh` still checks the signature, which fails for a shadowed or substituted file).
**Quota (`WARM_QUOTA`, default 20GiB):** objects are locked for 30 days, so the quota must hold at least 30 nightly sets plus the
weekly base backups, and nothing can be deleted early. Measure one night's set (`ls -l` of the nine files), multiply by 35 and add
headroom, but never set the quota above **25% of the free space on the Docker disk** (the hard quota stops MinIO from filling
the disk that also holds `pgdata`). Change it by exporting `WARM_QUOTA` and re-running `minio-init`.

### Install the warm tier

```sh
sh deploy/scripts/init-secrets.sh            # adds the four minio_* secrets and the minio leaf certificate if missing
LIVE="-f docker-compose.yml -f deploy/compose/prod.yml -f deploy/compose/mailcatcher.yml --profile waf --profile edge --profile storage"
docker compose $LIVE up -d --no-deps --build minio       # nothing else is recreated
docker compose $LIVE up -d --no-deps minio-init          # one-shot: exits 0 after printing "minio-init OK"
docker compose $LIVE --profile backup pull mc-backup     # the digest-pinned client image, once (the backup run must not pull)
grep -q '^WARM_TIER=' /etc/securelearn/backup.env && sed -i 's/^WARM_TIER=.*/WARM_TIER=1/' /etc/securelearn/backup.env \
  || echo 'WARM_TIER=1' >> /etc/securelearn/backup.env
```

`minio-init` is idempotent. It creates the bucket with `--with-lock`, sets default retention COMPLIANCE 30 days (and fails if
an existing bucket has no lock), imports the lifecycle, sets the quota and (re)creates the least-privilege user
`securelearn-backup-writer` (`deploy/minio/backup-writer-policy.json`). Copy `./secrets` to the offline drive after it has
generated the new secrets.

Each nightly run then uploads nine objects and `mc-transfer.sh` requires every object to report COMPLIANCE with a retain-until
at least 29 days ahead (exit 3 otherwise, which also catches a root user who shortened the bucket default). A warm-tier failure
never hides a good local dump: the dump is recorded `ok`, the unit fails visibly, and the dashboard line "Immutable copy (MinIO,
object lock)" shows FAILED or STALE (`warm_copy` event, same 26 h threshold as the dump).

### Verify WORM (after install, and when the tier changes)

Run as `mc` with `MC_HOST_warm` (root) and `MC_HOST_wr` (backup writer) set inside the `minio-init` container (see Root admin commands below)
(never printing the values). Expected results (recorded with real output in `docs/evidence/2026-12-05-minio-object-lock.md`):

| Proof | Command | Expected |
|---|---|---|
| 1 | writer: `mc rm wr/securelearn-backups/<obj>` | Access Denied |
| 2 | root: `mc rm --version-id <id> warm/securelearn-backups/<obj>` (also with `--bypass`) | `is WORM protected and cannot be overwritten` |
| 3 | root: `mc retention set --version-id <id> compliance 1d ...` and `mc retention clear --version-id <id> ...` | `Object is WORM protected` |
| 4 | root: `mc rb --force warm/securelearn-backups` | refused (`WORM protected`) |
| 5 | writer: `mc admin user list wr` | Access Denied |
| 6 | writer: `mc cp` of an existing name | a new version appears and the old version is still listed (`mc ls --versions`) |

Also `mc retention info --json warm/securelearn-backups/<obj>` on each of the nine objects: `"mode":"COMPLIANCE"` and `until`
about 30 days ahead; `mc retention info --default warm/securelearn-backups` reports COMPLIANCE 30 days.

### Root admin commands (rehearse first)

The root credential is mounted only into `minio` and `minio-init`, so use `minio-init`'s mounts with a shell entrypoint and build
`MC_HOST_` inside the container (nothing is printed or put on the host command line):

```sh
docker compose $LIVE run --rm -T --no-deps --entrypoint sh minio-init -c '
  MC_HOST_warm="https://$(cat /run/secrets/minio_root_user):$(cat /run/secrets/minio_root_password)@minio:9000"; export MC_HOST_warm
  MC_HOST_wr="https://$(cat /run/secrets/minio_backup_access_key):$(cat /run/secrets/minio_backup_secret_key)@minio:9000"; export MC_HOST_wr
  mc --config-dir /tmp/mc --quiet --no-color retention info --default warm/securelearn-backups
  mc --config-dir /tmp/mc --quiet --no-color du warm/securelearn-backups'
```

Replace the last two `mc` lines with the command you need (`wr` is the backup writer, `warm` is root). **Rehearse any root
change, and every root or writer credential rotation, on `securelearn-loadtest` first** (`deploy/compose/loadtest-minio.yml`).

### Restore from the warm tier

Use this when the local disk, the offline drive and the off-site copy are all unusable (or to prove the warm tier works).
On the restore host, with the stack's `storage` profile running and the private backup key available:

```sh
mkdir -p /srv/restore
deploy/backup/fetch-warm.sh dumps/securelearn-<ts>.dump.gpg /srv/restore    # downloads the dump, .sig and .sha256, then sha256sum -c
deploy/backup/restore.sh /srv/restore/securelearn-<ts>.dump.gpg             # signature, AES256 check, scratch restore, verification
```

Fetch `dumps/uploads-<ts>.tar.gpg` and `dumps/globals-<ts>.sql.gpg` the same way (same night as the dump). `fetch-warm.sh`
needs only the backup-writer secrets; the signature is verified by `restore.sh` exactly as for a local copy. Time the drill
against RTO 4 hours and record it in the restore-test log.

### Restore replays erasures (mandatory before reopening, D45)

Backups hold data that was later erased (they expire after 35 days, WORM lock 30 days). After **any** restore, before the system
is reopened to users, complete this checklist:

- [ ] Note the timestamp of the backup that was restored (the `<ts>` in the file name).
- [ ] List every `user.erase` and `privacy.retention.anonymise` audit event dated after that timestamp. Source, in order of
      preference: the damaged database if it is readable, the security log or SIEM export, the off-site audit export.
- [ ] Re-apply each one in the restored database. `privacy.retention.anonymise` events: run `manage.py apply_retention` (it is
      idempotent and re-selects every user past the retention period). `user.erase` events (`object_id` = the user id): in
      `manage.py shell` run `from apps.privacy.services import anonymise_user; anonymise_user(User.objects.get(pk=<object_id>))`
      for each id, then confirm that the number of anonymised users equals the number of events.
- [ ] Record who did it, the event count and the date in the restore log. Do not reopen until this is ticked.

## Restore test (every term, and after any change to the backup tooling)

1. On the restore host (private key available): `deploy/backup/restore.sh /path/securelearn-<ts>.dump.gpg --keep`.
   It first copies the dump and its `.sig` once into a private temp directory (needs free temp space for one
   encrypted dump) and reads only that copy from then on, so the file that is verified is the file that is
   decrypted (an `EXIT` trap deletes that directory, the filtered table-of-contents files and the copy inside the
   postgres container on every exit, including a refusal or failure; in scratch mode a run that ends before
   verification also records `backup.restore_test.failed` for the dashboard). Before decrypting anything it requires `<dump>.gpg.sig` and accepts only one good, current SHA-256+
   signature from the primary key whose fingerprint equals `BACKUP_SIGNER_FPR`, carrying the notation
   `backup-file@securelearn=<dump file name>` (so an older dump renamed to look newer is refused). A missing
   signature, tampered file, extra signatures, a signature by any other key (even one in the keyring), or a
   signature from a revoked or expired signing key is refused with `REFUSING: ...` and **exit 5**. The signature
   supersedes the `.sha256` file, which restore.sh no longer checks. It then decrypts once to read the dump's table of contents (this pass also lets gpg check
   the file's integrity before any database is touched), recreates the scratch database `securelearn_restore_test`
   (owner `lms_migrate`), creates the dump's extensions as `postgres`, restores everything else as `lms_migrate`,
   and prints row counts for `users`, `audit_logs`, `grades`. Without `--keep` it then drops the scratch database.
   *Extensions:* `pg_restore --role=lms_migrate` cannot run `CREATE EXTENSION pgaudit` (superuser only) or
   `COMMENT ON EXTENSION` (owner only). So the script creates each extension by name as superuser and leaves the
   `EXTENSION` / `COMMENT ... EXTENSION` entries out of the restore list (`pg_restore -L`). Only names in
   `RESTORE_EXTENSIONS` (default `pgaudit`) are accepted. A dump that contains any other extension is refused
   (exit 4) before anything is changed. This closes the CREATE EXTENSION path only: pg_restore still connects as
   `postgres` and `--role` is just `SET ROLE`, so a forged dump could `RESET ROLE`. That is why the signature check comes first:
   the forged-dump risk now applies only if the backup signing key is compromised (then rotate it and re-sign).
2. Compare the counts with production at the dump time, then prove the hash chain is intact on the restored copy
   (a read-only check as `lms_app` over TLS), and drop the scratch database:
   `docker compose exec -e DB_NAME=securelearn_restore_test backend python manage.py verify_audit_chain`
   (add `--anchor '<latest anchor JSON>'` to check it against the last signed anchor), then
   `docker compose exec postgres sh -c 'PGPASSWORD="$(cat /run/secrets/db_superuser_password)" psql -U postgres -c "DROP DATABASE securelearn_restore_test"'`.
3. Record the date, backup file, operator, duration and result in the restore-test log. A failed test is an
   incident (severity Medium) until a successful test is recorded.

## What the dump contains (and does not)

The logical dump covers every table, including the tables added by the SRS work: `submission_files` (metadata and scan
status only), `mfa_recovery_codes` (Argon2id hashes, never the codes), `refresh_tokens` and `sessions` (token hashes
only), `issued_transcripts` (signed payloads, hashes and signatures) and `grades.version`. It does **not** contain:

* **The coursework files are a separate archive.** They live in the `uploads` Docker volume
  (`/var/lib/securelearn/uploads`); the nightly job writes them to `dumps/uploads-<ts>.tar.gpg` (files/, clean/,
  quarantine/; tmp/ and orphans/ excluded), encrypted with the same AES256 pin, signed, checksummed, replicated and
  pruned like the dumps. Restore the database dump and the archive from the same night, or `submission_files` rows and
  stored bytes disagree (a missing file makes its download fail closed).
* **The ClamAV signature volume** (`clamav_db`): freshclam re-downloads it.
* **The signing keys** (`jwt_signing_key`, `transcript_signing_key`) and field-encryption keys: they live in Vault. Lose
  `transcript_signing_key` and old PDFs still verify only if its public key was kept in
  `transcript_previous_public_keys`; keep every retired public key (`docs/ops/key-rotation.md`).

### Restoring the uploads archive

On the restore host, after the database restore, with the backend running:

```sh
f=uploads-<ts>.tar.gpg
gpg --batch --verify "$f.sig" "$f"            # signature by BACKUP_SIGNER_FPR (same trust rules as the dump)
gpg --batch --status-fd 2 --decrypt "$f" 2>st.txt | docker compose exec -T backend tar -xf - -C /var/lib/securelearn/uploads
grep '^\[GNUPG:\] DECRYPTION_INFO' st.txt     # the cipher (third field) of every line must be 9 (AES256); otherwise discard the result
docker compose exec backend python manage.py rescan_pending_uploads   # re-queues PENDING rows; CLEAN files stay in clean/
```

Extract into an empty volume (a fresh `uploads` volume after a host loss). The files keep their UUID names, so nothing
else has to be mapped. Test this once per term with the database restore test, then delete the extracted copy.

## Full restore (data loss, host loss, corruption)

1. Declare the incident (`docs/ops/incident-response.md`); stop the application: `docker compose stop backend worker nginx waf`.
2. Provision an empty data volume: `docker compose down postgres && docker volume rm securelearn_pgdata`, then
   `docker compose up -d postgres redis` (the init scripts recreate roles, pgAudit and TLS).
3. Restore: `deploy/backup/restore.sh <dump.gpg> --production-empty` (refuses to run if the database is not empty).
   The init scripts have already created `pgaudit`, so the extension step is a no-op. Everything else is restored
   as `lms_migrate`, the same as in the restore test.
4. Run `docker compose up -d migrate pgaudit-grants` (re-applies grants and pgAudit object auditing), then
   `docker compose exec backend python manage.py verify_audit_chain`.
5. Complete the **erasure replay checklist** above (D45), then start the application, run the smoke test, record the data-loss window, and notify the Data Protection Officer if
   personal data was lost or exposed (72-hour clock, see incident response).

## Point-in-time recovery (e.g. a bad migration or malicious delete at 14:05)

1. Stop the application and postgres. Move the damaged `pgdata` volume aside (keep it for forensics).
2. Decrypt the newest **base backup before the target time** and extract it into a fresh `pgdata` volume:
   `gpg -d base-<ts>.tar.gz.gpg | tar -xz -C <volume>/` (also extract `pg_wal.tar.gz` inside it into `pg_wal/`).
3. Decrypt the needed WAL segments from `wal/*.gz.gpg` into the volume directory `/restore-wal` (gunzip each).
4. In the data directory create `recovery.signal` and set (in `postgresql.auto.conf`):
   `restore_command = 'cp /restore-wal/%f %p'`, `recovery_target_time = '2026-11-17 14:04:00+00'`,
   `recovery_target_action = 'promote'`.
5. Start postgres, watch the log until recovery completes, verify the data and `verify_audit_chain`, then remove
   the recovery settings, run a new base backup immediately, and resume service.

## Key custody

* Backup private key: two custodians each hold a share (Shamir via `ssss`/paper), stored in separate locked places.
  Test decryption of one recent backup every term during the restore test.
* The field-encryption keys (`docs/ops/key-rotation.md`) are **not** in the backup. They live in Vault; Vault's own
  snapshots are backed up separately and encrypted. Without the keys, `*_enc` columns in a restored database are
  unreadable, so restoring Vault is part of the full-restore drill.
