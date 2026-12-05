# Vault and secret handling

The application never talks to Vault directly. `apps/core/secrets.py` reads `/run/secrets/<name>` first, then the
environment. **Vault Agent** renders every secret as a file into that location, so Vault is a drop-in source
(design decision D14).

## Layout

| Vault KV v2 path | Field | Rendered file |
|---|---|---|
| `secret/securelearn/db` | `app_password`, `migrate_password` | `db_app_password`, `db_migrate_password` |
| `secret/securelearn/redis` | `password` | `redis_password` |
| `secret/securelearn/django` | `secret_key` | `django_secret_key` |
| `secret/securelearn/field-keys` | `keys` = `k1:<b64>,k2:<b64>` | `field_encryption_keys` |
| `secret/securelearn/turnstile` | `secret_key` | `turnstile_secret_key` |
| `secret/securelearn/jwt` | `signing_key` (Ed25519 PKCS#8 PEM), optional `previous_public_keys` | `jwt_signing_key`, `jwt_previous_public_keys` |
| `secret/securelearn/transcript` | `signing_key` (a different Ed25519 key), optional `previous_public_keys` | `transcript_signing_key`, `transcript_previous_public_keys` |
| `secret/securelearn/cloudflared` | `token` | `cloudflared_token` (add a template alike the others) |
| `secret/securelearn/minio` | `root_user`, `root_password`, `backup_access_key`, `backup_secret_key` | `minio_root_user`, `minio_root_password`, `minio_backup_access_key`, `minio_backup_secret_key` (WP7c, D44; alphanumeric only because the backup tooling embeds them in `MC_HOST_` URLs) |
| `pki/` (Vault PKI, intermediate of an offline root) | one role per leaf: `backend`, `nginx-client`, `redis`, `minio` (same SANs and key usages as `gen-internal-certs.sh`) | `tls/internal/<leaf>.crt` and `.key`, plus `tls/internal/ca.crt` (the CA chain). Production replaces `gen-internal-certs.sh` and keeps `ca.key` out of the host (D42) |

Config: `deploy/vault/agent.hcl`, templates in `deploy/vault/templates/*.ctmpl`, least-privilege policy
`deploy/vault/policy-securelearn-app.hcl` (read-only on `secret/data/securelearn/*`).

## Enable (profile `vault`)

1. In Vault: `vault policy write securelearn-app deploy/vault/policy-securelearn-app.hcl`; create an AppRole bound to
   it with a short `secret_id_ttl`, `secret_id_num_uses=1` and CIDR binding to the host.
2. The deploy job writes `secrets/vault-approle/role_id` and a fresh single-use `secret_id` (0600). The agent deletes
   the secret_id after reading it (`remove_secret_id_file_after_reading`).
3. Put your internal CA in `deploy/vault/vault-ca.pem` (never disable TLS verification).
4. `docker compose --profile vault up -d vault-agent`; rendered files appear in the `vault_rendered` volume.
5. Point the Compose `secrets:` entries (`file:`) at files from that volume (or mount the volume at `/run/secrets`)
   and remove the generated `./secrets/` values. Give each file the narrowest group permissions: the agent writes
   mode 0440; set the group per consumer where practical (CIS: no world-readable secrets).

The local `secrets/` directory is a development convenience (world-readable files inside a 0700 directory, a
Compose file-secret limitation). Never reuse its values in production.

## Rotation

* Passwords/Django key: write the new value in Vault; the agent re-renders; restart the consumers.
  Database passwords also need `ALTER ROLE ... PASSWORD` (do both in one change window).
* Field-encryption keys, JWT signing key and transcript signing key: see `docs/ops/key-rotation.md`.
* Turnstile secret: rotate in the Cloudflare dashboard, update Vault, restart backend and worker.
* Quarterly: review Vault audit device logs and AppRole usage; revoke unused `secret_id`s.
