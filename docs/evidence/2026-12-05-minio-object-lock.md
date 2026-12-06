# MinIO warm tier with Object Lock: rehearsal evidence, 2026-12-05

SRS M09-01 and M09-02, decision D44, work package WP7c. Everything below was run on the isolated Compose project
`securelearn-loadtest` (own network `172.31.247.0/24`, own volume, secrets from `./secrets-loadtest`). The live
project was not touched (health `https://securelearn.online/api/v1/health/` = 200 before and after; the live containers'
start times did not change). Access keys, secret keys and key material are never printed; `AccessKey` is redacted below.

## Setup

| Item | Value |
|---|---|
| MinIO server | `cgr.dev/chainguard/minio:latest-dev@sha256:3ba9d4f45ca08987e5820ce22646090cb238235ad1230d7a0671427472b5a60d` (index digest, resolved 2026-12-05), `minio version RELEASE.2026-11-23T00-10-37Z` |
| mc client | `cgr.dev/chainguard/minio-client:latest-dev@sha256:b66f46e21fbc0802d690cc858da5f4ee091432926a45cbf55ae830ea4c0ecad4` |
| Trivy (HIGH, CRITICAL, vuln) | minio image: 0 findings; minio-client image: 0 findings (`aquasec/trivy:latest`, 2026-12-05) |
| Rehearsal overlay | `docker compose -f docker-compose.yml -f deploy/compose/loadtest.yml -f deploy/compose/loadtest-minio.yml --profile storage up -d --build minio minio-init` |
| Result | `minio` healthy; `minio-init` exited 0 and printed `minio-init OK: bucket=securelearn-backups mode=COMPLIANCE days=30`; a second run of `minio-init` also exits 0 (idempotent) |

No port is published and only `minio`, `minio-init` and `mc-backup` are on `storage` (from `docker compose --profile storage --profile backup config`):

```
backend      networks app,data,egress     ports []
worker       networks data,egress,scan    ports []
nginx        networks app,edge            ports 127.0.0.1:8080, 127.0.0.1:8443 (unchanged)
minio        networks storage             ports []
minio-init   networks storage             ports []
mc-backup    networks storage             ports []
```

## Bucket state (as the root user)

```
Object locking 'COMPLIANCE' is configured for 30DAYS.
warm/securelearn-backups versioning is enabled
 expire-after-35d | Enabled | DAYS TO EXPIRE 35
Bucket `securelearn-backups` has hard quota of 20 GiB   (default WARM_QUOTA after review; at most 25% of free disk)
securelearn-backup-writer: policy attached to the backup user (AccessKey: <redacted>, Status: enabled)
```

## Replication with the real scripts

A throwaway GnuPG keyring made a signing and an encryption key. Three files (dump, globals, uploads tar) were encrypted with the
exact `encrypt()` flags (`--cipher-algo AES256`), signed with `sign_file` and checksummed, then uploaded with the real
`replicate_warm` from `deploy/backup/common.sh`, which runs `docker compose run --rm -T -v <BACKUP_DIR>:/backup:ro mc-backup put <9 files>`
(`deploy/backup/mc-transfer.sh` inside the container, uid 0, no capabilities, writer key):

```
copied to warm tier (object lock)
replicate_warm rc=0
dumps/globals-20261205T194633Z.sql.gpg (+ .sha256 + .sig)
dumps/securelearn-20261205T194633Z.dump.gpg (+ .sha256 + .sig)
dumps/uploads-20261205T194633Z.tar.gpg (+ .sha256 + .sig)        9 objects
```

`mc retention info --json` on an uploaded object: `{"mode":"COMPLIANCE","until":"2027-01-04T19:46:34.981Z", ...}` (uploaded at
19:46 on 2026-12-05, so the lock ends 30 days later). `mc stat` as the writer shows `X-Amz-Object-Lock-Mode: COMPLIANCE`.

Path validation (`mc-transfer.sh` exits 2 before reading any credential): `../etc/passwd`, `dumps/a b`, `wal/x`, `dumps/ok/../x` all give
`mc-transfer.sh: refusing path ...`, `rc=2`; no argument gives the usage line, `rc=2`.

## WORM proofs (exact error text)

(1) The backup writer cannot delete, with or without a version id:

```
$ mc rm wr/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg
mc: <ERROR> Failed to remove `wr/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg`. Access Denied.
$ mc rm --version-id <id> wr/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg
mc: <ERROR> Failed to remove `wr/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg`. Access Denied.
```

(2) **Root** cannot delete a locked version, not even with `--bypass`:

```
$ mc rm --version-id 5491c97f-b9d5-45f5-a0ae-b177fa3162c4 warm/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg
mc: <ERROR> Failed to remove `warm/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg`. Object, 'dumps/securelearn-20261205T194633Z.dump.gpg (Version ID=5491c97f-b9d5-45f5-a0ae-b177fa3162c4)' is WORM protected and cannot be overwritten
$ mc rm --version-id 5491c97f-... --bypass warm/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg
(same error)
```

(3) Root cannot shorten or clear the retention of a locked version:

```
$ mc retention set --version-id 5491c97f-... compliance 1d warm/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg
Unable to set object retention on `warm/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg`: Object is WORM protected and cannot be overwritten (version-id=5491c97f-...).
$ mc retention clear --version-id 5491c97f-... warm/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg
Unable to clear object retention on `warm/securelearn-backups/dumps/securelearn-20261205T194633Z.dump.gpg`: Object is WORM protected and cannot be overwritten (version-id=5491c97f-...).
```

The writer cannot either (`Object is WORM protected`; it also lacks the permission).

(4) Root cannot remove the bucket:

```
$ mc rb --force warm/securelearn-backups
mc: <ERROR> Failed to remove `warm/securelearn-backups`. Object, 'dumps/globals-20261205T194633Z.sql.gpg (Version ID=5b1a3326-f31f-42e5-8e32-80fbc19aa6f7)' is WORM protected and cannot be overwritten.
```

(5) The writer has no admin rights:

```
$ mc admin user list wr
mc: <ERROR> Unable to list user. Access Denied.
$ mc admin policy ls wr
mc: <ERROR> Unable to list policy. Access Denied.
```

(6) A `put` of an existing name creates a new version; the old version is still there:

```
100B  STANDARD baf0958b-eb74-4d91-87df-bb9e35624e3b v2 PUT securelearn-20261205T194633Z.dump.gpg
4.2KiB STANDARD 5491c97f-b9d5-45f5-a0ae-b177fa3162c4 v1 PUT securelearn-20261205T194633Z.dump.gpg
```

### Finding: root can change the bucket default for future objects

Object Lock protects existing versions, not the default for new ones. As root, `mc retention set --default compliance 1d warm/securelearn-backups`
succeeded (`Object locking 'COMPLIANCE' is configured for 1DAYS.`), and objects uploaded afterwards got a 1-day lock. Mitigation
added to `mc-transfer.sh put`: after every upload it requires COMPLIANCE and a lock ending at least 29 days ahead. With the default
shortened, the next upload printed:

```
mc-transfer.sh: dumps/securelearn-20261205T194750Z.dump.gpg lock ends too soon (2026-12-06T19:47:51); default retention was changed?
2026-12-05T19:47:51Z ERROR warm tier upload failed
```

which fails the systemd unit and turns the dashboard line red. The default was set back to 30 days (`mc retention set --default compliance 30d`,
or re-run `minio-init`, which does it). The one object that was written under the shortened default is locked for 1 day only; it was in a
disposable rehearsal volume.

## Restore from MinIO (drill)

`deploy/backup/fetch-warm.sh dumps/securelearn-20261205T194732Z.dump.gpg <dir>` (writer key, `mc-backup get`) downloaded the dump, `.sig`
and `.sha256`, then:

```
securelearn-20261205T194732Z.dump.gpg: OK                                  (sha256sum -c)
signature OK for securelearn-20261205T194732Z.dump.gpg (signed 2026-12-05)  (verify_backup_sig: BACKUP_SIGNER_FPR, name-bound, SHA-256+)
[GNUPG:] DECRYPTION_INFO 0 9 2                                              (cipher 9 = AES256, the restore.sh check)
elapsed 1 s
```

Not run here: the `restore.sh` scratch-database step (`pg_restore`), because the rehearsal project has no database and the dump used here
is synthetic. The operator runs `restore.sh` on the real first nightly dump (record the duration against RTO 4 h) and appends the
`restore_test ok` result below.

## Checks

* `shellcheck -S warning` is clean on `deploy/minio/init.sh`, `deploy/backup/{mc-transfer,fetch-warm,common,pg-dump-nightly,base-backup}.sh`.
  (`check-internal-tls.sh` keeps two pre-existing warnings, SC2164 and SC2046.)
* Static guards: `backend/apps/core/tests/test_minio_tier_config.py` (policy has no delete, retention or admin action; images pinned by digest;
  no ports; only the three storage services join `storage`; root credential only in `minio` and `minio-init`; `mc-transfer.sh` rejects unsafe paths).
* Teardown: `docker compose -f docker-compose.yml -f deploy/compose/loadtest.yml -f deploy/compose/loadtest-minio.yml -p securelearn-loadtest down -v`
  (removes only the loadtest volume; with host access this also deletes locked objects, which is D44 deviation 2).

## To do on the live site (operator, 11 to 12 December)

1. `docker compose $LIVE up -d --no-deps --build minio`, then `minio-init`; confirm `minio-init OK` and that backend, nginx, redis and postgres start times are unchanged.
2. Set `WARM_TIER=1`, run `pg-dump-nightly.sh` once; 9 objects, each `mc retention info` COMPLIANCE with `until` about 30 days ahead; the dashboard shows "Immutable copy" OK.
3. Repeat the six WORM proofs against the live bucket (use a test object, not a real backup, for the delete attempts).
4. Run the restore-from-warm drill with `restore.sh` and record the time.

## Re-run after review (same day, fresh `securelearn-loadtest` project, torn down with `-p securelearn-loadtest down -v`)

Changes exercised: backup-writer user added with the keys on stdin (no secret on any command line; static test
`test_init_never_puts_a_secret_on_a_command_line`), policy with `s3:GetObjectVersion` and `s3:ListBucketVersions`, `mc-transfer.sh`
with `case` path checks, pre-upload default-retention check and `get --version-id`, `replicate_warm` under `timeout`, quota default 20 GiB.

* `minio-init` exited 0 (`minio-init OK: bucket=securelearn-backups mode=COMPLIANCE days=30`); quota `hard quota of 20 GiB`; writer policy attached.
* Nightly set (9 objects) through the real `replicate_warm`: `copied to warm tier (object lock)`, rc 0.
* All six WORM proofs repeated with the same results as above (writer `Access Denied`; root `is WORM protected and cannot be overwritten`
  for delete, `--bypass`, retention set and clear, and `mc rb --force`; writer `mc admin user list` `Access Denied`).
* Root admin command through `docker compose ... run --rm -T --no-deps --entrypoint sh minio-init -c '...'` (MC_HOST built inside the
  container): `Object locking 'COMPLIANCE' is configured for 30DAYS.`, `9.3KiB 9 objects securelearn-backups`.

**Version-id fetch drill.** The writer overwrote `dumps/securelearn-20261205T201305Z.dump.gpg` with 100 random bytes (new version). Then:

```
$ fetch-warm.sh --list dumps/securelearn-20261205T201305Z.dump.gpg
100B  STANDARD 6235ea2f-cfea-4c82-83ed-6519f7115d85 v2 PUT securelearn-20261205T201305Z.dump.gpg
4.2KiB STANDARD 8902c28c-8141-4416-b461-e0d7fe499cff v1 PUT securelearn-20261205T201305Z.dump.gpg
...
$ fetch-warm.sh dumps/securelearn-20261205T201305Z.dump.gpg <dir>                     # latest = the shadow
REFUSING: checksum of securelearn-20261205T201305Z.dump.gpg does not match its .sha256
$ fetch-warm.sh --version-id 8902c28c-8141-4416-b461-e0d7fe499cff dumps/securelearn-20261205T201305Z.dump.gpg <dir>
fetched securelearn-20261205T201305Z.dump.gpg from the warm tier, sha256 matches
signature OK for securelearn-20261205T201305Z.dump.gpg (signed 2026-12-05)
[GNUPG:] DECRYPTION_INFO 0 9 2
```

MinIO version ids are UUIDs, so the `[0-9a-f-]` 36-character check holds.

**Default retention check.** With the bucket default shortened to 1 day by root, `replicate_warm` printed
`mc-transfer.sh: bucket default retention is 1 days (< 30)` and `ERROR warm tier upload failed`, and the object-version count stayed at 11
(nothing was uploaded). The default was then set back to 30 days.

**Timeout.** With a stub `docker` that sleeps and `WARM_TIMEOUT=2`, `replicate_warm` returned 124, logged `upload timed out` and ran `docker rm -f mc-backup-<pid>`.
