#!/usr/bin/env bash
# WP6 orchestration: pytest suite, authenticated ZAP active scan, evidence in docs/evidence/dast/<date>/ (Git Bash).
#
# Runs ONLY against the isolated load-test Compose project (never the live securelearn project). Prerequisites:
#   * the project is up and seeded:  see loadtest/README.md and security-tests/README.md
#   * SL_PASSWORD (= DEMO_PASSWORD) and SL_TOTP_SEED (= DEMO_TOTP_SEED) exported
# Evidence is appended to $OUT: remove an old directory first when re-running.
# Usage:  SL_PASSWORD=... SL_TOTP_SEED=... sh security-tests/run_dast.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd -W 2>/dev/null || pwd)"
export MSYS_NO_PATHCONV=1

PROJECT="${DAST_PROJECT:-securelearn-loadtest}"
[ "$PROJECT" = "securelearn-loadtest" ] || { echo "refusing project '$PROJECT': DAST runs only on securelearn-loadtest" >&2; exit 2; }
: "${SL_PASSWORD:?set SL_PASSWORD (the seed's DEMO_PASSWORD)}"
: "${SL_TOTP_SEED:?set SL_TOTP_SEED (the seed's DEMO_TOTP_SEED)}"
export SL_PASSWORD SL_TOTP_SEED

DATE="${DAST_DATE:-$(date -u +%F)}"
OUT="${OUT:-docs/evidence/dast/$DATE}"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af}"  # tag "stable" = 2.17.0
PY_IMAGE="python:3.12-slim"
NETWORK="${PROJECT}_edge"
BASE="https://nginx:8443"
TTL_ZAP=3600
LT="docker compose -p $PROJECT -f docker-compose.yml -f deploy/compose/loadtest.yml"
DAST="$LT -f deploy/compose/dast.yml"
# nginx's "auth" zone is 600 r/min in the load-test overlay (10 r/min in production); pace below it.
AUTH_RATE="${SL_AUTH_RATE_PER_MIN:-240}"

# the load-test overlay bind-mounts this generated copy of nginx.conf (limit_conn raised for the single scanner address)
sed 's/limit_conn perip 50;/limit_conn perip 5000;/' deploy/nginx/nginx.conf > deploy/loadtest/nginx.loadtest.conf
mkdir -p "$OUT/zap" security-tests/out
OUTABS="$ROOT/$OUT"
WORK="$ROOT/security-tests/out"            # auth.env, openapi copy; git-ignored, removed at the end
trap 'rm -rf "$WORK"' EXIT

echo "== 1. stack health"
$LT ps --status running --services | grep -qx backend || { echo "load-test backend is not running" >&2; exit 1; }
docker run --rm --network "$NETWORK" curlimages/curl:latest -sk -H 'Host: localhost:8443' "$BASE/api/v1/health/" | grep -q '"ok"'

run_py() {  # run_py <extra docker args...> -- <command...>
  docker run --rm --network "$NETWORK" -e PYTHONDONTWRITEBYTECODE=1 "$@"
}

echo "== 2. pytest (default 600 s token TTL)"
$LT exec -T backend python -c "
import django; django.setup()
from django.conf import settings
from apps.accounts.services import tokens
from cryptography.hazmat.primitives import serialization
pub = tokens.signing_key()[1].public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
print(pub.decode()); print('ttl', settings.JWT_ACCESS_TTL_SECONDS)" > "$WORK/backend-info.txt"   # public key only
sed -n '/BEGIN PUBLIC KEY/,/END PUBLIC KEY/p' "$WORK/backend-info.txt" > "$WORK/jwt_public.pem"
TTL_DEFAULT="$(grep -o 'ttl [0-9]*' "$WORK/backend-info.txt" | cut -d' ' -f2) s"
set +e
run_py -v "$ROOT/security-tests:/work/security-tests:ro" -v "$OUTABS:/out" -v "$WORK/jwt_public.pem:/work/jwt_public.pem:ro" \
  -e SL_BASE_URL="$BASE" -e SL_ORIGIN=https://localhost:8443 -e SL_HOST_HEADER=localhost:8443 \
  -e SL_PASSWORD -e SL_TOTP_SEED -e SL_EVIDENCE_DIR=/out -e SL_JWT_PUBLIC_PEM_FILE=/work/jwt_public.pem \
  -e SL_AUTH_RATE_PER_MIN="$AUTH_RATE" -w /work/security-tests "$PY_IMAGE" \
  sh -c 'pip install -q --no-cache-dir --disable-pip-version-check -r requirements.txt >/dev/null 2>&1 && python -m pytest -q -W ignore --junitxml=/out/pytest-junit.xml' \
  | tee "$OUT/pytest-report.txt"
PYTEST_RC=${PIPESTATUS[0]}
set -e
echo "pytest exit code: $PYTEST_RC"

echo "== 3. ZAP (access-token TTL ${TTL_ZAP} s, D41)"
IDS="$($LT exec -T backend python manage.py shell -c "
from apps.academics.models import CourseOffering
from apps.accounts.models import User
print('OFFERING', CourseOffering.objects.filter(course__code='CS101').first().pk)
print('USER', User.objects.get(email='student@demo.securelearn.invalid').pk)")"
OFFERING_ID="$(printf '%s
' "$IDS" | sed -n 's/^OFFERING //p')"; USER_ID="$(printf '%s
' "$IDS" | sed -n 's/^USER //p')"
cp docs/api/openapi.yaml "$WORK/openapi.src.yaml"
run_py -v "$ROOT/security-tests:/work/security-tests:ro" -v "$WORK:/out" "$PY_IMAGE"   python -I /work/security-tests/zap/prepare_openapi.py /out/openapi.src.yaml /out/openapi.yaml "$OFFERING_ID" "$USER_ID"
mkdir -p "$WORK/out"
DEMO_JWT_ACCESS_TTL_SECONDS=$TTL_ZAP DEMO_THROTTLE_ANON=100000/min DEMO_THROTTLE_USER=100000/min $DAST up -d --force-recreate backend worker
docker restart "${PROJECT}-nginx-1" >/dev/null     # nginx re-resolves the recreated backend address
for i in $(seq 1 40); do
  docker run --rm --network "$NETWORK" curlimages/curl:latest -sk -H 'Host: localhost:8443' "$BASE/api/v1/health/" | grep -q '"ok"' && break; sleep 3
done
# wait out the pytest TOTP steps and the DRF "auth" window before signing in again
sleep 65
run_py -v "$ROOT/security-tests:/work/security-tests:ro" -v "$WORK:/out" -e SL_PASSWORD -e SL_TOTP_SEED -e ZAP_OUT=/out \
  -w /work/security-tests "$PY_IMAGE" \
  sh -c 'pip install -q --no-cache-dir --disable-pip-version-check -r requirements.txt >/dev/null 2>&1 && python zap/get_auth.py'
# the ZAP container runs as uid 1000; give it the work dir
chmod -R a+rwX "$WORK" 2>/dev/null || true
set +e
docker run --rm --network "$NETWORK" --env-file "$WORK/auth.env" -v "$WORK:/zap/wrk:rw" "$ZAP_IMAGE" \
  zap.sh -cmd -config connection.sslAcceptAll=true -autorun /zap/wrk/af-plan.yaml > "$WORK/zap-console.log" 2>&1
ZAP_RC=$?
set -e
echo "ZAP exit code: $ZAP_RC"
cp "$WORK"/out/zap-report.* "$OUT/zap/" 2>/dev/null || true
cp "$WORK/zap-console.log" "$OUT/zap/zap-console.log"

echo "== 4. restore the default stack (600 s token TTL)"
$LT up -d --force-recreate backend worker
docker restart "${PROJECT}-nginx-1" >/dev/null

echo "== 5. redact and scan for secrets"
cp "$WORK/auth.env" "$WORK/auth.env.copy"
run_py -v "$ROOT/security-tests:/work/security-tests:ro" -v "$OUTABS:/out" -v "$WORK/auth.env.copy:/work/auth.env:ro" -e SL_PASSWORD -e SL_TOTP_SEED \
  "$PY_IMAGE" python -I /work/security-tests/summarize.py redact /out /work/auth.env
SCAN="clean"
while IFS='=' read -r key value; do
  [ -n "$value" ] || continue
  IFS=';' read -ra parts <<< "$value"
  for part in "${parts[@]}"; do
    part="${part# }"; part="${part#Bearer }"; part="${part#*=}"; [ "${#part}" -ge 8 ] || part=""
    [ -n "$part" ] || continue
    if grep -rqF -- "$part" "$OUT"; then SCAN="LEAK for $key"; fi
  done
done < "$WORK/auth.env"
grep -rqF -- "$SL_PASSWORD" "$OUT" && SCAN="LEAK: password"
grep -rqF -- "$SL_TOTP_SEED" "$OUT" && SCAN="LEAK: totp seed"
grep -rqE 'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.' "$OUT" && SCAN="LEAK: JWT-shaped string"
echo "secret scan: $SCAN"

echo "== 6. SUMMARY.md"
FACTS=$(printf '{"date":"%s","commit":"%s","project":"%s","base_url":"%s","ttl_default":"%s","ttl_zap":"%s s","zap_image":"%s","secret_scan":"%s"}' \
  "$DATE" "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" "$PROJECT" "$BASE" "$TTL_DEFAULT" "$TTL_ZAP" "$ZAP_IMAGE" \
  "Grep of this directory for the access token, session and refresh cookies, CSRF token, demo password, TOTP seed and any JWT-shaped string: $SCAN.")
run_py -i -v "$OUTABS:/out" "$PY_IMAGE" python -I - summary /out "$FACTS" < security-tests/summarize.py
[ "$PYTEST_RC" -eq 0 ] && [ "$SCAN" = "clean" ] || { echo "DAST run finished with problems (pytest rc=$PYTEST_RC, scan=$SCAN)" >&2; exit 1; }
echo "done: $OUT"
