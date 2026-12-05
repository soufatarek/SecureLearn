#!/bin/sh
# Generates local development secrets under ./secrets (git-ignored). Production secrets
# come from Vault (Vault Agent renders them to the same file names).
set -eu
export MSYS_NO_PATHCONV=1   # Git Bash on Windows would otherwise rewrite -subj "/CN=..."
cd "$(dirname "$0")/../.."
mkdir -p secrets/tls
chmod 700 secrets secrets/tls
# Files must be readable by the non-root container users (postgres uid 70, app uid 10001,
# nginx uid 101) because Compose bind-mounts file secrets with host permissions. The
# directory itself is private. Production: Vault Agent renders per-service files (WP7).
umask 022
# gen NAME [LENGTH]: random alphanumeric secret, created only if missing.
gen() { [ -s "secrets/$1" ] || head -c 96 /dev/urandom | base64 | tr -d '\n/+=' | head -c "${2:-48}" > "secrets/$1"; }
for name in db_superuser_password db_migrate_password db_app_password db_readonly_password \
            db_audit_password redis_password; do gen "$name"; done
gen django_secret_key 64
# Cloudflare Turnstile ALWAYS-PASS test secret (documented by Cloudflare). LOCAL USE ONLY: it accepts every
# token. Production: the real secret is rendered by Vault Agent into /run/secrets/turnstile_secret_key.
[ -s secrets/turnstile_secret_key ] || printf %s "1x0000000000000000000000000000000AA" > secrets/turnstile_secret_key
if [ ! -s secrets/field_encryption_keys ]; then
  printf 'k1:%s' "$(head -c 32 /dev/urandom | base64 | tr -d '\n')" > secrets/field_encryption_keys
fi
# Ed25519 key that signs the short-lived access JWTs (D32). The private key never leaves /run/secrets.
if [ ! -s secrets/jwt_signing_key ]; then
  openssl genpkey -algorithm ed25519 -out secrets/jwt_signing_key
  chmod 0644 secrets/jwt_signing_key   # read by the non-root app user via the bind mount; secrets/ stays 0700
fi
# Separate Ed25519 key that signs issued transcripts (D36). Never the JWT key; only the backend mounts it.
if [ ! -s secrets/transcript_signing_key ]; then
  openssl genpkey -algorithm ed25519 -out secrets/transcript_signing_key
  chmod 0644 secrets/transcript_signing_key   # read by the non-root app user via the bind mount; secrets/ stays 0700
fi
# Optional PEM bundle of previous transcript PUBLIC keys (rotation, so old PDFs keep verifying). Empty by default.
[ -e secrets/transcript_previous_public_keys ] || : > secrets/transcript_previous_public_keys
# Optional PEM bundle of previous Ed25519 PUBLIC keys (rotation). Empty by default.
[ -e secrets/jwt_previous_public_keys ] || : > secrets/jwt_previous_public_keys
if [ ! -s secrets/tls/origin.key ]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
    -keyout secrets/tls/origin.key -out secrets/tls/origin.crt \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
  # nginx-unprivileged runs as uid 101 and reads this bind-mounted key; openssl writes it 0600 for the
  # creating user, which only works on Docker Desktop. Self-signed local/CI key; secrets/ stays 0700.
  chmod 0644 secrets/tls/origin.key
fi
sh deploy/scripts/gen-pg-certs.sh
echo "Secrets ready in ./secrets (never commit them)."
