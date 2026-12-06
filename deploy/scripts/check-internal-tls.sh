#!/bin/sh
# Internal transport checks (D42, WP7a): proves the mTLS and TLS 1.3 properties on a RUNNING project.
#   sh deploy/scripts/check-internal-tls.sh [PROJECT]     # default: securelearn (live); securelearn-loadtest for the rehearsal
# Prints PASS/FAIL per line and exits non-zero on any FAIL. Read-only: it only execs into running containers and starts
# throwaway containers (no published port, read-only, no capabilities) on the project's app network. No key material,
# password or token is printed. Needs the project up (backend, nginx, redis, postgres).
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
PROJECT="${1:-securelearn}"
case "$PROJECT" in
  securelearn) SECDIR=secrets; IMAGE=securelearn-backend:local ;;
  securelearn-loadtest) SECDIR=secrets-loadtest; IMAGE=securelearn-loadtest-backend:local ;;
  *) echo "check-internal-tls.sh: unknown project '$PROJECT'" >&2; exit 2 ;;
esac
CERTDIR="$SECDIR/tls/internal"
HERE="$(pwd -W 2>/dev/null || pwd)"   # Windows path for Docker Desktop under Git Bash; plain pwd elsewhere

cid() { docker ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -n 1; }
BACKEND="$(cid backend)"; NGINX="$(cid nginx)"; REDIS="$(cid redis)"; WORKER="$(cid worker)"
for pair in "backend:$BACKEND" "nginx:$NGINX" "redis:$REDIS" "worker:$WORKER"; do
  [ -n "${pair#*:}" ] || { echo "FAIL  ${pair%%:*} container of project $PROJECT is not running" >&2; exit 1; }
done

FAILS=0
ok()   { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; FAILS=$((FAILS + 1)); }

# One client for every probe. Environment: HOST PORT PATH_ CA CERT KEY MAXV (12|13) MODE (http|tls|hs).
# Prints exactly one line: "STATUS <n>", "VERSION <tls>" or "ERR <ExceptionName>: <message>". Never prints key material.
CLIENT_PY='
import http.client, os, socket, ssl
host, port = os.environ["HOST"], int(os.environ["PORT"])
mode = os.environ.get("MODE", "tls")
try:
    if mode == "http":
        c = http.client.HTTPConnection(host, port, timeout=5)
    else:
        ctx = ssl.create_default_context(cafile=os.environ["CA"])
        if os.environ.get("MAXV") == "12":
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        if os.environ.get("CERT"):
            ctx.load_cert_chain(os.environ["CERT"], os.environ["KEY"])
        if mode == "hs":
            with socket.create_connection((host, port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=os.environ.get("SNI", host)) as t:
                    print("VERSION", t.version())
            raise SystemExit(0)
        c = http.client.HTTPSConnection(host, port, timeout=5, context=ctx)
    c.request("GET", os.environ.get("PATH_", "/api/v1/health/"))
    print("STATUS", c.getresponse().status)
except SystemExit:
    raise
except Exception as e:
    print("ERR", type(e).__name__ + ":", str(e)[:120].replace("\n", " "))
'

# in_backend KEY=VAL ... : run the client inside the backend container (its own /run/secrets are the credentials).
in_backend() { docker exec -i $(for kv in "$@"; do printf -- '-e %s ' "$kv"; done) "$BACKEND" python -c "$CLIENT_PY" 2>&1 | tail -n 1; }

# throwaway CERTFILE KEYFILE : a fresh container on the app network presenting the named internal certificate.
throwaway() {
  docker run --rm -i --network "${PROJECT}_app" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$HERE/$CERTDIR/ca.crt:/c/ca.crt:ro" -v "$HERE/$CERTDIR/$1.crt:/c/leaf.crt:ro" -v "$HERE/$CERTDIR/$1.key:/c/leaf.key:ro" \
    -e HOST=backend -e PORT=8000 -e CA=/c/ca.crt -e CERT=/c/leaf.crt -e KEY=/c/leaf.key -e MODE=tls \
    --entrypoint python "$IMAGE" -c "$CLIENT_PY" 2>&1 | tail -n 1
}

# T1 plain HTTP to gunicorn is not answered
r="$(in_backend HOST=127.0.0.1 PORT=8000 MODE=http)"
case "$r" in "STATUS 200"*) bad "T1 plain HTTP to backend:8000 was answered ($r)" ;; *) ok "T1 backend refuses plain HTTP ($r)" ;; esac

# T2 TLS without a client certificate is refused
r="$(in_backend HOST=backend PORT=8000 CA=/run/secrets/internal_ca_cert)"
case "$r" in "STATUS 200"*) bad "T2 TLS without client certificate was accepted" ;; *) ok "T2 no client certificate is refused ($r)" ;; esac

# T3 TLS 1.2-only client (with a valid client certificate) is refused
r="$(in_backend HOST=backend PORT=8000 CA=/run/secrets/internal_ca_cert CERT=/run/secrets/backend_tls_cert KEY=/run/secrets/backend_tls_key MAXV=12)"
case "$r" in "STATUS 200"*) bad "T3 TLS 1.2 client was accepted" ;; *) ok "T3 TLS 1.2-only client is refused ($r)" ;; esac

# T4 a serverAuth-only certificate (redis.crt) cannot act as a client certificate
r="$(throwaway redis)"
case "$r" in "STATUS 200"*) bad "T4 redis.crt was accepted as a client certificate" ;; *) ok "T4 redis.crt as client certificate is refused ($r)" ;; esac

# T5 the nginx client certificate is accepted
r="$(throwaway nginx-client)"
case "$r" in "STATUS 200"*) ok "T5 nginx-client.crt gets 200 over mTLS" ;; *) bad "T5 nginx-client.crt was not accepted ($r)" ;; esac

# T6 nginx healthcheck (nginx -> mTLS -> gunicorn) is healthy
h="$(docker inspect -f '{{.State.Health.Status}}' "$NGINX" 2>/dev/null)"
[ "$h" = healthy ] && ok "T6 nginx health status is healthy" || bad "T6 nginx health status is '$h'"

# T7 Redis does not answer a plaintext client
r="$(docker exec "$REDIS" sh -c 'timeout 5 redis-cli -h 127.0.0.1 -p 6379 ping 2>&1' | tr -d '\r')"
case "$r" in *PONG*) bad "T7 Redis answered a plaintext PING" ;; *) ok "T7 Redis gives no PONG without TLS ($(echo "$r" | head -n 1 | cut -c1-60))" ;; esac

# T8 Redis refuses a TLS 1.2-only client
r="$(in_backend HOST=redis PORT=6379 CA=/run/secrets/internal_ca_cert MODE=hs MAXV=12)"
case "$r" in VERSION*) bad "T8 Redis accepted TLS 1.2 ($r)" ;; *) ok "T8 Redis refuses a TLS 1.2-only client ($r)" ;; esac

# T9 hostname verification is on: a client built from the real settings.CACHES options, pointed at the Redis container IP
# (not in the certificate SAN), must fail certificate verification.
RIP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_data\").IPAddress}}" "$REDIS")"
r="$(docker exec -i -e RIP="$RIP" "$BACKEND" python - 2>&1 <<'PY' | tail -n 1
import os
import django
django.setup()
import redis
from django.conf import settings
cfg = settings.CACHES["default"]
url = cfg["LOCATION"].replace("@redis:", "@" + os.environ["RIP"] + ":")
try:
    pool = redis.ConnectionPool.from_url(url, **cfg["OPTIONS"])
    redis.Redis(connection_pool=pool).ping()
    print("CONNECTED")
except Exception as e:
    print("ERR", type(e).__name__ + ":", str(e)[:120].replace("\n", " "))
PY
)"
case "$r" in *erif*|*ismatch*|*ertificate*) ok "T9 settings.CACHES client connecting by IP fails certificate verification ($r)" ;; *) bad "T9 unexpected result: $r" ;; esac

# T10 Postgres session from the backend is TLS (pg_stat_ssl)
r="$(docker exec -i "$BACKEND" python - 2>&1 <<'PY' | tail -n 1
import django
django.setup()
from django.db import connection
with connection.cursor() as c:
    c.execute("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
    ssl_on, version = c.fetchone()
print("PG", ssl_on, version)
PY
)"
case "$r" in "PG True TLSv1.3"*) ok "T10 Postgres session: ssl=t, TLSv1.3" ;; *) bad "T10 Postgres session: $r" ;; esac
PGV="${r#PG True }"

# T11 negotiated protocol per hop
G="$(in_backend HOST=backend PORT=8000 CA=/run/secrets/internal_ca_cert CERT=/run/secrets/backend_tls_cert KEY=/run/secrets/backend_tls_key MODE=hs SNI=backend)"
R="$(in_backend HOST=redis PORT=6379 CA=/run/secrets/internal_ca_cert MODE=hs)"
echo "      gunicorn: $G | redis: $R | postgres: $PGV"
[ "$G" = "VERSION TLSv1.3" ] && [ "$R" = "VERSION TLSv1.3" ] && [ "$PGV" = "TLSv1.3" ] \
  && ok "T11 gunicorn, Redis and Postgres all negotiated TLSv1.3" || bad "T11 not every hop negotiated TLSv1.3"

# T12 Redis does not run as root
u="$(docker exec "$REDIS" id -u | tr -d '\r')"
[ "$u" = 999 ] && ok "T12 Redis runs as uid 999" || bad "T12 Redis runs as uid '$u'"

# T13 Django cache (sessions, jti deny-list, limiter) works over Redis TLS from the backend
r="$(docker exec -i "$BACKEND" python - 2>&1 <<'PY' | tail -n 1
import django
django.setup()
from django.core.cache import cache
cache.set("wp7a-check", "ok", 30)
print("CACHE", cache.get("wp7a-check"))
cache.delete("wp7a-check")
PY
)"
[ "$r" = "CACHE ok" ] && ok "T13 Django cache set/get over Redis TLS" || bad "T13 Django cache: $r"

# T14 Celery broker over Redis TLS: the worker answers a ping
r="$(docker exec "$WORKER" celery -A config inspect ping -t 10 2>&1 | tr -d '\r')"
case "$r" in *pong*) ok "T14 celery inspect ping answered by the worker over the TLS broker" ;; *) bad "T14 celery inspect ping: $(echo "$r" | tail -n 2 | tr '\n' ' ' | cut -c1-120)" ;; esac

# T15 nginx keeps a CSP chosen by the upstream (the coursework download's `sandbox`) and gives nginx-generated or
# policy-less API responses the fixed API policy. A throwaway mTLS stub stands in for gunicorn behind a throwaway copy of
# the project's nginx (same image, nginx.conf and snippets), on a private network: no ClamAV or upload is needed.
NET="${PROJECT}-csptest-$$"
STUB="${NET}-stub"; NGX="${NET}-nginx"
cleanup_csp() { docker rm -f "$STUB" "$NGX" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
NGINX_IMAGE="$(docker inspect -f '{{.Config.Image}}' "$NGINX")"
cleanup_csp
if docker network create --internal "$NET" >/dev/null 2>&1; then
  docker run -d --name "$STUB" --network "$NET" --network-alias backend --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$HERE/$CERTDIR/ca.crt:/c/ca.crt:ro" -v "$HERE/$CERTDIR/backend.crt:/c/leaf.crt:ro" -v "$HERE/$CERTDIR/backend.key:/c/leaf.key:ro" \
    --entrypoint python "$IMAGE" -c '
import http.server, ssl
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        if self.path.startswith("/api/v1/sandbox/"):
            self.send_header("Content-Security-Policy", "default-src '"'"'none'"'"'; sandbox")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a):
        pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain("/c/leaf.crt", "/c/leaf.key")
ctx.load_verify_locations("/c/ca.crt")
ctx.verify_mode = ssl.CERT_REQUIRED
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8000), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
' >/dev/null 2>&1
  docker run -d --name "$NGX" --network "$NET" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --tmpfs /tmp --tmpfs /etc/nginx/rendered:uid=101,gid=101,mode=0755 -e NGINX_ENVSUBST_OUTPUT_DIR=/etc/nginx/rendered -e TURNSTILE_SITE_KEY=x \
    -v "$HERE/deploy/nginx/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$HERE/deploy/nginx/rate-limits.conf:/etc/nginx/snippets/rate-limits.conf:ro" \
    -v "$HERE/$SECDIR/tls/origin.crt:/etc/nginx/tls/origin.crt:ro" -v "$HERE/$SECDIR/tls/origin.key:/etc/nginx/tls/origin.key:ro" \
    -v "$HERE/$CERTDIR/ca.crt:/run/secrets/internal_ca_cert:ro" -v "$HERE/$CERTDIR/nginx-client.crt:/run/secrets/nginx_client_cert:ro" \
    -v "$HERE/$CERTDIR/nginx-client.key:/run/secrets/nginx_client_key:ro" "$NGINX_IMAGE" >/dev/null 2>&1
  sleep 4
  sb="$(docker exec "$NGX" curl -ksi https://127.0.0.1:8443/api/v1/sandbox/ 2>&1 | tr -d '\r' | grep -i '^content-security-policy')"
  fx="$(docker exec "$NGX" curl -ksi https://127.0.0.1:8443/api/v1/plain/ 2>&1 | tr -d '\r' | grep -i '^content-security-policy')"
  n_sb="$(echo "$sb" | grep -ci 'content-security-policy')"
  case "$sb" in *"default-src 'none'; sandbox"*) [ "$n_sb" = 1 ] && ok "T15a upstream CSP with sandbox is kept, once" || bad "T15a CSP header sent $n_sb times" ;; *) bad "T15a sandbox CSP lost: $sb" ;; esac
  case "$fx" in *"default-src 'none'; frame-ancestors 'none'"*) ok "T15b a response without a CSP gets the fixed API policy" ;; *) bad "T15b fixed API CSP missing: $fx" ;; esac
else
  bad "T15 could not create the throwaway network"
fi
cleanup_csp

echo
if [ "$FAILS" -eq 0 ]; then echo "check-internal-tls.sh: all checks PASS (project $PROJECT)"; exit 0; fi
echo "check-internal-tls.sh: $FAILS check(s) FAILED (project $PROJECT)"; exit 1
