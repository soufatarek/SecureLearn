# Restore drill, 2026-12-05 (isolated load-test project)

Scope: a real GPG-encrypted, signed dump made by the unmodified `deploy/backup/pg-dump-nightly.sh`, restored by the unmodified
`deploy/backup/restore.sh` in scratch mode, with row counts compared. Runbook: `docs/ops/backup-restore.md`.
Operator: project author (scripted). Host: Windows 11, Docker Desktop, Git Bash. Target: Compose project `securelearn-loadtest`
(Postgres 16, `config.settings.demo`, own `secrets-loadtest` passwords, seeded with the demo data and 500 synthetic students, i.e. the
data left by load-test run 4). The live project `securelearn` was not touched. Data is synthetic only.

## Result: PASS

| Check | Result |
|---|---|
| Dump produced by `pg-dump-nightly.sh` (unmodified) | OK in 3.95 s: `securelearn-20261205T204807Z.dump.gpg` 376,869 bytes, plus globals and uploads archives, each with `.sha256` and `.sig` |
| Encryption | GPG public-key (throwaway RSA-3072 recipient), `--cipher-algo AES256` |
| Signature | detached ed25519 signature, SHA512, file-name notation; `restore.sh`: `signature OK ... (signed 2026-12-05)` |
| Cipher gate | `cipher check OK: AES256` |
| TOC | 381 entries, extensions created as superuser: `pgaudit` |
| Scratch restore (`restore.sh DUMP --keep`) | OK in 5.3 s into `securelearn_restore_test`; `backup.restore_test.ok` audit event recorded |
| Row counts, all 42 public tables, source taken immediately before the dump vs restored | **identical** (`diff` empty) |
| Audit chain on the restored database | `Audit chain OK (514 rows)` (`verify_audit_chain` with `DB_NAME=securelearn_restore_test`) |
| Negative control: one byte of the dump overwritten | `REFUSING: signature on ... does not verify`, exit 5, nothing restored |
| Scratch database removed | yes; `pg_database` then lists postgres, securelearn, template0, template1 |

Key tables (source = restored): `users` 510, `audit_logs` 514, `user_roles` 510, `enrolments` 1007, `refresh_tokens` 1000,
`sessions` 500, `roles` 6, `permissions` 71, `role_permissions` 115, `courses` 2, `course_offerings` 2, `grades` 0, `submissions` 0.

## How it was run

Both scripts already take the project from the environment, so **no script was changed** (`COMPOSE_PROJECT` and `COMPOSE_DIR` in the
env file, default `securelearn` unchanged). A throwaway env file (kept in the scratchpad, not in the repo; it holds only paths and public
key ids) pointed them at the load-test project:

```sh
COMPOSE_DIR="<repo>"  COMPOSE_PROJECT=securelearn-loadtest  BACKUP_DIR=<scratch>/bk
GPG_RECIPIENT=drill-throwaway@example.invalid
BACKUP_SIGNING_KEY=<ed25519 fpr>  BACKUP_SIGNER_FPR=<same fpr>      # no OFFLINE_DIR / OFFSITE_RSYNC, WARM_TIER unset
export GNUPGHOME=/tmp/sl-drill-gnupg                                 # throwaway keyring, short path (gpg-agent socket limit), deleted afterwards
export COMPOSE_FILE="docker-compose.yml:deploy/compose/loadtest.yml" COMPOSE_PATH_SEPARATOR=":"   # so `dc` sees the load-test overlay
gpg --batch --passphrase '' --quick-generate-key drill-throwaway@example.invalid rsa3072 encrypt never
gpg --batch --passphrase '' --quick-generate-key securelearn-drill-signing ed25519 sign never
BACKUP_ENV_FILE=<env> bash deploy/backup/pg-dump-nightly.sh
BACKUP_ENV_FILE=<env> bash deploy/backup/restore.sh <dump>.dump.gpg --keep
```

Counts were taken with `query_to_xml('select count(*) ...')` over every `public` base table, in the source before the dump and in the
restored scratch database, then compared with `diff`. Caveats: the encryption key is a throwaway key whose private half was on the same
host (a drill of the tooling, not of the offline-key procedure); the restore is into the same Postgres server as the source; the
`uploads` archive was empty (the load test uploads nothing); the dump is small (synthetic data), so the timings are not an RTO figure. The
keyring and the scratch database were deleted; the load-test project was then torn down with `down -v`.
