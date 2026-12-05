#!/bin/sh
# Local/dev CA + PostgreSQL server certificate for sslmode=verify-full.
#   sh deploy/scripts/gen-pg-certs.sh [DIR]      # idempotent; DIR defaults to "secrets" (init-secrets.sh passes it)
# Output (git-ignored): DIR/tls/pg/{ca.crt, ca.key, server.crt, server.key}
# The server cert has SAN DNS:postgres (the compose hostname) and DNS:localhost.
# Production: use your internal CA (Vault PKI) and keep ca.key offline; only ca.crt is distributed.
set -eu
export MSYS_NO_PATHCONV=1   # Git Bash on Windows would otherwise rewrite -subj "/CN=..."
cd "$(dirname "$0")/../.."
S="${1:-secrets}"
case "$S" in
  ''|.*|*[!A-Za-z0-9_-]*) echo "gen-pg-certs.sh: directory must be a plain name in the repository root" >&2; exit 2 ;;
esac
dir="$S/tls/pg"
mkdir -p "$dir"; chmod 700 "$S" "$S/tls" "$dir" 2>/dev/null || true
umask 077
if [ ! -s "$dir/ca.key" ] || [ ! -s "$dir/ca.crt" ]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -days 1825 -nodes -keyout "$dir/ca.key" -out "$dir/ca.crt" \
    -subj "/CN=SecureLearn Dev DB CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi
if [ ! -s "$dir/server.key" ] || [ ! -s "$dir/server.crt" ]; then
  openssl req -newkey rsa:3072 -nodes -keyout "$dir/server.key" -out "$dir/server.csr" -subj "/CN=postgres" 2>/dev/null
  printf 'subjectAltName=DNS:postgres,DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > "$dir/server.ext"
  openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
    -sha256 -days 397 -out "$dir/server.crt" -extfile "$dir/server.ext" 2>/dev/null
  rm -f "$dir/server.csr" "$dir/server.ext" "$dir/ca.srl"
fi
# Compose bind-mounts file secrets with host permissions; the entrypoint re-installs the key as 0600 postgres.
chmod 644 "$dir/ca.crt" "$dir/server.crt" "$dir/server.key"; chmod 600 "$dir/ca.key"
echo "Postgres TLS material ready in $dir"
