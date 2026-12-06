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
   `grade_history` is insert-only (an UPDATE trigger blocks rewrites), so the backend (`lms_app`) skips it, reports
   `skipped_insert_only` and exits non-zero with a pointer here. Run the command a second time as the table owner:
   `docker compose -f docker-compose.yml -f deploy/compose/prod.yml -f deploy/compose/mailcatcher.yml run --rm --no-deps migrate python manage.py rotate_field_keys`. `--report` must show no rows on the old key id
   (for all columns, including `grade_history.reason_enc`) before the old key is removed.
6. Repeat step 4: it must list only `k2`. Keep `k1` for the backup retention period (35 days): older backups need it
   to be readable; archive it in Vault with a retire date.
7. Remove `k1` from the active key set only after the last backup that still contains `k1` data has expired or been
   re-encrypted. Record the rotation in the change log.


# Transcript signing key rotation and revocation (D36)

Signed transcripts use their own Ed25519 key, `secrets/transcript_signing_key` (Vault:
`secret/securelearn/transcript`, field `signing_key`). It is mounted on the backend only and must never equal the
JWT key; `prod.py` refuses to start otherwise (it compares public keys).

Each issued transcript stores the `kid` (RFC 7638 thumbprint) of the key that signed it. Verification looks the
`kid` up in the current key plus the retired public keys, and `GET /api/v1/records/transcripts/public-keys/` lists
all of them.

## Routine rotation (old PDFs must keep verifying)

1. Extract the public half of the current key: `openssl pkey -in secrets/transcript_signing_key -pubout`.
2. Append that PEM block to `secrets/transcript_previous_public_keys` (Vault: field `previous_public_keys` of
   `secret/securelearn/transcript`). `prod.py` accepts only Ed25519 public keys and refuses the JWT public key
   or the new current key in the bundle.
3. Generate the new key (`openssl genpkey -algorithm ed25519 -out secrets/transcript_signing_key`), restart the
   backend. New transcripts carry the new `kid`; old ones still verify through the bundle.

## Revocation by kid (key compromise)

Removing a public key from `transcript_previous_public_keys` makes every transcript signed with that `kid` answer
`valid: false` at the next restart, because the verifier no longer has a key for it. For a compromised
*current* key: rotate as above but do NOT add the old public key to the bundle. Students re-download a new signed
PDF. A single transcript is revoked by setting `issued_transcripts.revoked_at` (the only permitted change to that
table; erasure does this automatically).

# Access-token (JWT) signing key rotation (D32)

The access token is an EdDSA JWT signed with `secrets/jwt_signing_key` (Vault: `secret/securelearn/jwt`, field
`signing_key`); the `kid` header is the RFC 7638 thumbprint of the public key. Access tokens live at most 15 minutes
(`JWT_ACCESS_TTL_SECONDS`, capped at 900 by `prod.py`) and are useless without the matching server-side session.

1. Append the current PUBLIC key (`openssl pkey -in secrets/jwt_signing_key -pubout`) to
   `secrets/jwt_previous_public_keys` (Vault: field `previous_public_keys`).
2. Generate the new key (`openssl genpkey -algorithm ed25519 -out secrets/jwt_signing_key`) and restart `backend`,
   `worker` and `migrate`. Tokens signed by the old key keep verifying until they expire; new tokens use the new key.
3. After 15 minutes remove the old public key from the bundle. **Compromised key:** do not add it to the bundle: every
   outstanding token is refused at once (users are refreshed or sign in again; refresh tokens are server-side rows,
   so they do not depend on this key). If sessions themselves may be stolen, also revoke them (`recover_account` or
   rotate `DJANGO_SECRET_KEY`, which logs everyone out and re-keys device binding).

# Internal service certificates (D42)

The internal CA and the leaf certificates (`backend`, `nginx-client`, `redis`, `minio`) live in `secrets/tls/internal/`, made
by `sh deploy/scripts/gen-internal-certs.sh`. Leaves last 397 days, the CA five years. Run
`sh deploy/scripts/gen-internal-certs.sh --check` monthly: it fails when a leaf is within 30 days of expiry, does not verify,
has the wrong key usage or name (only `backend` and `nginx-client` may carry `clientAuth`), and warns when the CA
expires before a leaf.

1. Bring `ca.key` back from offline storage (the script refuses to issue anything without it and never replaces `ca.crt`).
2. `sh deploy/scripts/gen-internal-certs.sh --renew <backend|nginx-client|redis|minio>` (add the directory name first for
   `secrets-loadtest`). The CA is unchanged, so the other certificates keep working.
3. **A renewed file does nothing until its container is recreated**, because secrets are read at start-up and gunicorn and
   Redis keep the old certificate in memory:
   `docker compose $LIVE up -d --no-deps --force-recreate <service>` where `<service>` is `backend` for `backend`, `nginx`
   for `nginx-client`, `redis` for `redis` and `minio` for `minio` (`--profile storage`; MinIO reloads nothing at runtime, and
   the backups that night wait for it: renew outside 02:00 to 03:30). **Renewing the Redis certificate restarts Redis, which signs every user out and
   clears the jti deny-list and the limiter counters**: do it in a quiet hour and announce it.
4. Re-run `check-internal-tls.sh` and `--check`, then return `ca.key` to offline storage.
5. Renewing the CA itself needs a new `ca.crt` on every service, so all four leaves are reissued and all of
   `backend`, `worker`, `migrate`, `nginx` and `redis` are recreated in one window.

## CA rollover (overlap)

Keep every service trusting both CAs while the leaves move. (1) Generate the new CA in a scratch directory and append its
certificate to `secrets/tls/internal/ca.crt`, so `ca.crt` holds the old CA and the new CA (the services trust either).
(2) Recreate `backend`, `worker`, `migrate`, `nginx`, `redis` and `minio` so they read the bundle. (3) Reissue the four leaves from
the new CA (`--renew <leaf>` once `ca.key` is the new key, one leaf per window; recreate its service). (4) When every leaf comes
from the new CA, replace `ca.crt` with the new CA alone and recreate the services again. `--check` verifies each leaf against
whatever `ca.crt` holds, so it passes during the overlap.

## MinIO backup-writer key rotation (D44)

The backup scripts use the least-privilege user `securelearn-backup-writer`, whose key pair is `secrets/minio_backup_access_key`
and `secrets/minio_backup_secret_key` (Vault in production). `minio-init` can be re-run at any time and re-applies the
user from those files, so rotating the secret is:

1. Overwrite `secrets/minio_backup_secret_key` with the new value (alphanumeric, 48 characters, no spaces or quotes).
2. `docker compose $LIVE --profile storage run --rm minio-init`. It runs `mc admin user add` with the new secret (which
   replaces the secret of the existing access key) and keeps the policy attached.
3. Run `fetch-warm.sh` for last night's dump to prove the new key works, and the next nightly run proves `put`.

To change the access key as well, add the new user (new `minio_backup_access_key`, re-run `minio-init`), then remove the old
user as root: `mc admin user remove warm <old-access-key>`. Object Lock is unaffected: no credential can change a locked version.
Rotating the MinIO root credential: stop `minio`, change both `minio_root_*` files, start `minio` and `minio-init`
(the root credential is mounted only into those two services). **Rehearse every rotation on `securelearn-loadtest` first** (`deploy/compose/loadtest-minio.yml`; see `backup-restore.md`, Root admin commands).
