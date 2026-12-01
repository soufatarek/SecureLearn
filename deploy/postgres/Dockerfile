# syntax=docker/dockerfile:1
# PostgreSQL 16 with pgAudit, TLS bootstrap and WAL archiving hooks.
# (Alpine has no pgaudit package; the PGDG apt repo is preconfigured in the official Debian image.)
FROM python:3.12-slim AS cacerts
FROM postgres:16-bookworm
# apt uses HTTPS, with the CA bundle copied from the python:3.12-slim stage because the base ships no ca-certificates; Release files remain signed via Signed-By.
COPY --from=cacerts /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
 && sed -i 's|http://apt.postgresql.org|https://apt.postgresql.org|g' /etc/apt/sources.list.d/pgdg.list \
 && apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends postgresql-16-pgaudit \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /wal-archive /etc/securelearn \
 && chown postgres:postgres /wal-archive && chmod 700 /wal-archive
COPY deploy/postgres/entrypoint-tls.sh /usr/local/bin/entrypoint-tls.sh
COPY deploy/postgres/wal-archive.sh /usr/local/bin/wal-archive.sh
COPY deploy/postgres/pg_hba.conf /etc/securelearn/pg_hba.conf
# Separate RUN so the upstream binary is whited out in its own layer (Trivy otherwise still reports it).
RUN rm -f /usr/local/bin/gosu
COPY deploy/postgres/gosu-setpriv.sh /usr/local/bin/gosu
# The upstream gosu is a Go binary with a stale Go stdlib (26 HIGH/CRITICAL CVEs per Trivy).
# Replace it with a setpriv (util-linux) wrapper; the official docker-entrypoint.sh calls `gosu`.
RUN chmod 0755 /usr/local/bin/entrypoint-tls.sh /usr/local/bin/wal-archive.sh /usr/local/bin/gosu \
 && chmod 0644 /etc/securelearn/pg_hba.conf
# DS-0002 exception (must start as root for TLS key install, then drops to postgres): path-scoped in /.trivyignore.yaml
ENTRYPOINT ["entrypoint-tls.sh"]
CMD ["postgres"]
