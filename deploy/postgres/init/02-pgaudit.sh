#!/bin/sh
# pgAudit: session logging of DDL and role changes (set in the server command line) plus
# OBJECT audit: every SELECT/INSERT/UPDATE/DELETE on a table granted to role
# pgaudit_auditor is logged. The grants for the sensitive tables are applied after the
# schema exists by deploy/postgres/pgaudit-grants.sql (compose service `pgaudit-grants`).
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE EXTENSION IF NOT EXISTS pgaudit;
CREATE ROLE pgaudit_auditor NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB;
SQL
