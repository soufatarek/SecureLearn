#!/bin/sh
# Copies the TLS key material from Docker secrets into a postgres-owned tmpfs directory
# (Postgres refuses a private key that is not mode 0600 and owned by its own user), then
# hands over to the official entrypoint, which drops privileges to the postgres user.
set -eu
TLS_DIR=/var/lib/postgresql-tls
if [ "$(id -u)" = "0" ]; then
  mkdir -p "$TLS_DIR"
  install -m 0600 -o postgres -g postgres /run/secrets/pg_server_key  "$TLS_DIR/server.key"
  install -m 0644 -o postgres -g postgres /run/secrets/pg_server_cert "$TLS_DIR/server.crt"
  install -m 0644 -o postgres -g postgres /run/secrets/pg_ca_cert     "$TLS_DIR/ca.crt"
  chmod 0700 "$TLS_DIR"; chown postgres:postgres "$TLS_DIR"
fi
exec docker-entrypoint.sh "$@"
