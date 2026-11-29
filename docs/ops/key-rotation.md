# Field-encryption key rotation

Encrypted columns (AES-256-GCM, `*_enc`): `user_profiles` (national id, phone, birth date, address),
`mfa_factors.secret_enc`, `questions.answer_key_enc`. Each value carries its key id (`kid`), so old and new keys
coexist during rotation (`apps/core/crypto.py`, not modified by this procedure).

Rotate at least yearly, and immediately after suspected key exposure.

1. Generate: `docker compose run --rm backend python manage.py generate_keys --kid k2` (use only the
   `FIELD_ENCRYPTION_KEYS` value; store it in Vault, never in Git or tickets).
2. Set the new key set to `k1:<old>,k2:<new>` and `FIELD_ENCRYPTION_ACTIVE_KEY=k2` (Vault entry and `.env`), redeploy
   backend, worker and migrate. New writes now use `k2`; old rows still decrypt with `k1`.
3. Take a backup first (`deploy/backup/pg-dump-nightly.sh`).
4. Report only: `docker compose run --rm backend python manage.py rotate_field_keys --report` (rows per key id).
5. Rotate: `docker compose run --rm backend python manage.py rotate_field_keys` (add `--dry-run` first if wanted,
   `--batch-size N` for large tables). Properties: batched, one transaction per batch, idempotent and resumable,
   compare-and-swap writes (a row edited concurrently is skipped and picked up on the next run), no plaintext
   logged, one audit row `crypto.rotate_field_keys` per run (counts only). The exit status is non-zero if any value
   could not be decrypted (usually a missing historic key).
6. Repeat step 4: it must list only `k2`. Keep `k1` for the backup retention period (35 days): older backups need it
   to be readable; archive it in Vault with a retire date.
7. Remove `k1` from the active key set only after the last backup that still contains `k1` data has expired or been
   re-encrypted. Record the rotation in the change log.
