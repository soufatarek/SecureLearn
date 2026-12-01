#!/bin/sh
# Runs once, on first start of an empty data volume, as the postgres superuser.
# Least-privilege roles (design section 3):
#   lms_migrate  - owns the schema; used only by the one-shot migrate service
#   lms_app      - runtime DML only, no DDL, subject to row-level security
#   lms_readonly - SELECT only (reporting / QA exports)
#   lms_audit    - SELECT on audit_logs only (granted by core migration 0001)
set -eu

secret() { tr -d '\n' < "/run/secrets/$1"; }

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v db="$POSTGRES_DB" \
  -v migrate_pw="$(secret db_migrate_password)" \
  -v app_pw="$(secret db_app_password)" \
  -v ro_pw="$(secret db_readonly_password)" \
  -v audit_pw="$(secret db_audit_password)" <<'SQL'
SET password_encryption = 'scram-sha-256';
CREATE ROLE lms_migrate LOGIN PASSWORD :'migrate_pw' NOSUPERUSER NOCREATEROLE NOCREATEDB;
CREATE ROLE lms_app LOGIN PASSWORD :'app_pw' NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
CREATE ROLE lms_readonly LOGIN PASSWORD :'ro_pw' NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
CREATE ROLE lms_audit LOGIN PASSWORD :'audit_pw' NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;

ALTER ROLE lms_app SET idle_in_transaction_session_timeout = '60s';
ALTER DATABASE :"db" OWNER TO lms_migrate;
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO lms_migrate, lms_app, lms_readonly, lms_audit;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO lms_migrate;
GRANT USAGE ON SCHEMA public TO lms_app, lms_readonly, lms_audit;

ALTER DEFAULT PRIVILEGES FOR ROLE lms_migrate IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO lms_app;
ALTER DEFAULT PRIVILEGES FOR ROLE lms_migrate IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO lms_app;
ALTER DEFAULT PRIVILEGES FOR ROLE lms_migrate IN SCHEMA public
    GRANT SELECT ON TABLES TO lms_readonly;
SQL
