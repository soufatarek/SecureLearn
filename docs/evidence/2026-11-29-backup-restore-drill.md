# Backup and restore drill, 2026-11-29

Scope: prove that `deploy/backup/pg-dump-nightly.sh` output can be decrypted and restored, and that the audit hash
chain and anchor survive the round trip. Runbook: `docs/ops/backup-restore.md`.
Operator: project author (scripted, task P3-1). Host: Windows 11 + Docker Desktop, Git Bash. Stack: project `securelearn`,
Postgres 16.16 (`securelearn-postgres-1`, TLS required).

Safety: the live database `securelearn` was only read (pg_dump, row counts, verify). Restore target was a new
scratch database `securelearn_restore_drill` on the same server, dropped at the end. The `pgdata` volume was not
touched; no `docker compose down`.

## Result: PASS (with one defect found in `restore.sh`, see Findings)

| Check | Result |
|---|---|
| Encrypted backup produced by the unmodified repo script | OK, 1.7 s, dump 37,207 bytes (.gpg) |
| sha256 checksum file verifies | OK |
| Decrypt + restore into scratch DB | OK (1.0 s) after the pgaudit workaround below |
| Row counts live vs restored | identical for 10 tables |
| Audit hash chain on restored DB | `Audit chain OK (52 rows)` |
| Latest anchor vs restored DB | OK (id 52, same head hash, 52 rows); forged anchor rejected (negative control) |
| md5 over all `audit_logs.hash` ordered by id | identical live and restored |
| Scratch DB removed | yes; `pg_database` lists only postgres, template0, template1, securelearn |

## 1. Encrypted backup

Adaptation: the script assumes `/etc/securelearn/backup.env` and a host GPG public key. The same script was run
unmodified with `BACKUP_ENV_FILE` pointing at a throwaway env file (scratchpad, not in the repo) containing
`COMPOSE_DIR`, `BACKUP_DIR` (scratchpad `bk/`) and `GPG_RECIPIENT=drill-throwaway@example.invalid`. No
`OFFLINE_DIR` / `OFFSITE_RSYNC`, so replication was skipped. A throwaway RSA-3072 key (no passphrase) was generated
for the drill only; the keyring was deleted afterwards. The keyring had to live at a short path
(`/tmp/sl-drill-gnupg`) because gpg-agent failed on the long scratchpad path ("socket name ... is too long").

```sh
gpg --batch --passphrase '' --quick-generate-key drill-throwaway@example.invalid rsa3072 encrypt never
BACKUP_ENV_FILE=<scratch>/backup.env bash deploy/backup/pg-dump-nightly.sh
# 2026-11-28T22:28:31Z nightly backup OK: securelearn-20261128T222830Z.dump.gpg     (real 0m1.724s)
```

Files: `securelearn-20261128T222830Z.dump.gpg` (+ `.sha256`), `globals-20261128T222830Z.sql.gpg` (+ `.sha256`).
(Timestamps in the file names are UTC.)

## 2. Decrypt and restore into scratch DB

`restore.sh` hardcodes the scratch name `securelearn_restore_test`; the equivalent commands were run by hand with
the required name `securelearn_restore_drill`. `psql_in` below is the script's own pattern
(`docker exec ... psql -U postgres`, password read from the container secret).

```sh
sha256sum -c securelearn-20261128T222830Z.dump.gpg.sha256        # OK
psql_in -d postgres -c "CREATE DATABASE securelearn_restore_drill OWNER lms_migrate"
# Exactly as restore.sh does it:
gpg --batch --decrypt DUMP.gpg | docker exec -i securelearn-postgres-1 sh -c \
  'PGPASSWORD="$(cat /run/secrets/db_superuser_password)" pg_restore -U postgres -d securelearn_restore_drill \
   --no-owner --role=lms_migrate --exit-on-error'
# pg_restore: error: could not execute query: ERROR:  permission denied to create extension "pgaudit"
# HINT:  Must be superuser to create this extension.
```

Workaround used (not applied to the repo script): pre-create the extension as superuser, then restore with a
table-of-contents list that omits EXTENSION entries.

```sh
psql_in -d securelearn_restore_drill -c "CREATE EXTENSION pgaudit WITH SCHEMA public"
pg_restore -l drill.dump | grep -v " EXTENSION " > drill.list
pg_restore -U postgres -d securelearn_restore_drill --no-owner --role=lms_migrate --exit-on-error -L drill.list drill.dump
# real 0m1.025s, no errors (346 TOC entries)
```

(The decrypted dump and list were copied into the container `/tmp` and deleted afterwards; the decrypted copy in
the scratchpad was deleted.)

## 3. Verification

Row counts (live `securelearn` vs `securelearn_restore_drill`, identical):
users 8, audit_logs 52, grades 1, django_migrations 26, courses 2, enrolments 5, user_roles 8, submissions 1,
consents 0, sessions 5.

Audit chain, using the real management command against the restored copy by overriding the DB name for the
backend process (runs as `lms_app` over verify-full TLS; confirmed connected to the scratch DB):

```sh
docker exec securelearn-backend-1 python manage.py verify_audit_chain                     # live: Audit chain OK (52 rows), 1.3 s
docker exec -e DB_NAME=securelearn_restore_drill securelearn-backend-1 python manage.py verify_audit_chain
# Audit chain OK (52 rows), 1.1 s
docker exec securelearn-backend-1 python manage.py anchor_audit_chain                    # live anchor
# {"last_id": 52, "last_hash": "a11a828e...7340", "rows": 52, "ts": "2026-11-28T22:29:14+00:00", "signature": "70f7a1a0..."}
docker exec -e DB_NAME=securelearn_restore_drill securelearn-backend-1 \
  python manage.py verify_audit_chain --anchor '<anchor JSON>'
# Audit chain OK (52 rows)
```

Negative control: the same anchor with `rows` altered (52 to 53) gives `Audit anchor check FAILED: anchor signature
invalid`. Cross-check: `md5(string_agg(hash,'' order by id))` over `audit_logs` is `e7f760215f3f34f1c29b5a25c21e7766`
on both live and restored. The anchor was taken from live after the dump; no audit rows were written in between
(both 52), so a matching anchor is meaningful.

## 4. Cleanup

`DROP DATABASE securelearn_restore_drill`; container temp files removed; throwaway GPG keyring, env file and
decrypted dump deleted. The encrypted drill artefacts remain in the scratchpad only and can no longer be
decrypted (private key destroyed).

## Findings

1. **Defect: `deploy/backup/restore.sh` fails on a real dump.** `pg_restore --role=lms_migrate --exit-on-error`
   cannot run `CREATE EXTENSION pgaudit` (and `COMMENT ON EXTENSION`), which need superuser/ownership, so both the
   scratch and `--production-empty` paths abort. Not fixed here because the right fix is a design choice (pre-create
   extensions as superuser and skip EXTENSION TOC entries as above, or restore as `postgres` and re-own objects).
   This matters for the 4-hour RTO: the full-restore runbook cannot currently succeed as written.
2. `restore.sh` verification only prints counts for users/audit_logs/grades and defers the chain check for scratch
   restores; the drill showed `DB_NAME=<scratch>` on the backend container is a working way to run it.
3. On Windows/Git Bash gpg-agent needs a short `GNUPGHOME`; irrelevant on the Linux production host.
4. Not exercised: base backup, WAL shipping/PITR, off-site and offline replication, `prune.sh` retention, globals
   restore, Vault key restore (field-encrypted `*_enc` columns were not decrypted in this drill).

## Fix (Finding 1), 2026-11-29

Change: `deploy/backup/restore.sh` now works in two passes. **Pass 1**: decrypt, run `pg_restore -l` and drain the
rest of the stream (so gpg checks integrity before any database is touched). The script then reads the extension
names from the `EXTENSION` TOC entries and refuses (exit 4) any name not in `RESTORE_EXTENSIONS` (default
`pgaudit`). It does not run SQL text from the dump as superuser. **Then**: create or check the target DB, and run
`CREATE EXTENSION IF NOT EXISTS <name>` as `postgres` for each allowed name. **Pass 2**: decrypt again and run
`pg_restore --no-owner --role=lms_migrate --exit-on-error -L <list>`, where the list leaves out the `EXTENSION`
and `COMMENT - EXTENSION` entries. The plaintext dump is never written to disk. Only the TOC list (object names,
no data) is stored, as a 0600 temp file, removed on exit. The scratch DB name stays hardcoded
(`securelearn_restore_test`): the runbook does not need another name, and a fixed name keeps an operator from
pointing the drop/create at the wrong database. Runbook updated (restore-test steps 1-2, full-restore step 3).

Proof against the running stack (new throwaway key at `/tmp/sl-fix-gnupg`, dump made by the unmodified
`pg-dump-nightly.sh`, `securelearn-20261128T223235Z.dump.gpg`):

```text
$ restore.sh securelearn-20261128T223235Z.dump.gpg --keep          # no manual steps, rc=0, 3.4 s
securelearn-20261128T223235Z.dump.gpg: OK
TOC: 333 entries, extensions created as superuser: pgaudit
DROP DATABASE / CREATE DATABASE / CREATE EXTENSION
restored into securelearn_restore_test; verifying row counts
users|8  audit_logs|52  grades|1                                   # live: 8 / 52 / 1
$ docker exec -e DB_NAME=securelearn_restore_test securelearn-backend-1 python manage.py verify_audit_chain
Audit chain OK (52 rows)                                           # connected as lms_app, ssl=t, db=securelearn_restore_test
$ ... verify_audit_chain --anchor '<live anchor, last_id 52, head a11a828e...7340>'   -> Audit chain OK (52 rows)
$ ... same anchor with rows 52->53                                 -> Audit anchor check FAILED: anchor signature invalid
md5(string_agg(hash,'' order by id)) live = restored = e7f760215f3f34f1c29b5a25c21e7766
$ restore.sh DUMP.gpg                                              # default mode: restore, counts, scratch DB dropped, rc=0
$ RESTORE_EXTENSIONS=pgcrypto restore.sh DUMP.gpg                  # negative control
REFUSING: dump contains extension 'pgaudit' which is not in RESTORE_EXTENSIONS (pgcrypto)   # rc=4, no DB created
```

Least privilege check on the restored copy: every table, sequence, view and function in `public` is owned by
`lms_migrate`. The only `postgres`-owned objects are `pgaudit_ddl_command_end()` and `pgaudit_sql_drop()`, which
are members of the pgaudit extension (`pg_depend` deptype `e`).

`--production-empty` was **not** run against the live server. It was tested on an isolated throwaway server: a
separate compose project `securelearn-fixtest` (postgres + redis only, its own `securelearn-fixtest_*` volumes and
networks, no published ports), started empty by the real init scripts. Result: `NOTICE: extension "pgaudit"
already exists, skipping`, restore OK, counts 8/52/1. The script's last step (`exec backend`) failed only because
that project has no backend (its `app` network has a fixed subnet that clashes with the live stack). Runbook step 4
was then run in that project (`run --no-deps migrate`: "No migrations to apply"; `run --no-deps pgaudit-grants`: OK),
and `verify_audit_chain` ran from the backend image on the fixtest data network: `Audit chain OK (53 rows)`
(row 53 is the `rbac.catalogue_sync` event written by `sync_rbac`; the md5 over rows 1-52 matches live). After
the test, the fixtest project was stopped with a plain `down`, and its two volumes were removed by exact name.

Cleanup: scratch DB dropped (`pg_database`: postgres, securelearn, template0, template1). Throwaway keyring, env
files and encrypted test dumps deleted. Live containers were never restarted, and `securelearn_pgdata` was not
touched. **Correction to section 2/4 above:** the drill's decrypted `drill.dump` (plaintext, mode 0644) and
`drill.list` were still in `securelearn-postgres-1:/tmp`. They were deleted during this fix.
