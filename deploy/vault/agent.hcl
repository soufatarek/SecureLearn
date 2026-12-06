# Vault Agent: authenticates with AppRole and renders every secret the stack needs as a FILE.
# Run with: docker compose --profile vault up -d vault-agent   (docs/ops/vault.md)
# Files land in the `vault_rendered` volume; mount it (read-only) into each service in place of
# the ./secrets bind mounts, or point the Compose `secrets:` entries at the rendered files.
# apps/core/secrets.py already reads /run/secrets/<name> first, so the application needs no change.

pid_file = "/tmp/vault-agent.pid"

vault {
  address = "https://vault.internal:8200"       # overridden by VAULT_ADDR
  ca_cert = "/vault/config/vault-ca.pem"        # internal CA; never disable TLS verification
}

auto_auth {
  method "approle" {
    config = {
      role_id_file_path                   = "/vault/approle/role_id"
      secret_id_file_path                 = "/vault/approle/secret_id"
      remove_secret_id_file_after_reading = true     # secret_id is single-use, delivered by the deploy job
    }
  }
}

# One template per secret so file ownership/permissions can differ per consumer.
template {
  source      = "/vault/config/templates/db_app_password.ctmpl"
  destination = "/vault/rendered/db_app_password"
  perms       = "0440"
}
template {
  source      = "/vault/config/templates/db_migrate_password.ctmpl"
  destination = "/vault/rendered/db_migrate_password"
  perms       = "0440"
}
template {
  source      = "/vault/config/templates/redis_password.ctmpl"
  destination = "/vault/rendered/redis_password"
  perms       = "0440"
}
template {
  source      = "/vault/config/templates/django_secret_key.ctmpl"
  destination = "/vault/rendered/django_secret_key"
  perms       = "0440"
}
template {
  source      = "/vault/config/templates/field_encryption_keys.ctmpl"
  destination = "/vault/rendered/field_encryption_keys"
  perms       = "0440"
  # Rotation: add the new "kidN:base64" to the KV entry, then `manage.py rotate_field_keys`.
}
template {
  source      = "/vault/config/templates/jwt_signing_key.ctmpl"
  destination = "/vault/rendered/jwt_signing_key"
  perms       = "0440"
}
template {
  source      = "/vault/config/templates/transcript_previous_public_keys.ctmpl"
  destination = "/vault/rendered/transcript_previous_public_keys"
  perms       = "0440"
  # Rotation: keep the retired transcript PUBLIC key in secret/securelearn/transcript (previous_public_keys)
  # for as long as old PDFs must verify; see docs/ops/key-rotation.md.
}
template {
  source      = "/vault/config/templates/transcript_signing_key.ctmpl"
  destination = "/vault/rendered/transcript_signing_key"
  perms       = "0440"
}
template {
  source      = "/vault/config/templates/jwt_previous_public_keys.ctmpl"
  destination = "/vault/rendered/jwt_previous_public_keys"
  perms       = "0440"
  # Rotation: put the old PUBLIC key into secret/securelearn/jwt (field previous_public_keys) until
  # the longest access-token lifetime (15 min) has passed, then remove it.
}
template {
  source      = "/vault/config/templates/turnstile_secret_key.ctmpl"
  destination = "/vault/rendered/turnstile_secret_key"
  perms       = "0440"
}
