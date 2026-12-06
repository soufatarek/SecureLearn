#!/bin/sh
# Internal service CA and leaf certificates for in-stack TLS (D42, WP7a).
#   sh deploy/scripts/gen-internal-certs.sh [DIR] [--renew NAME | --check]
#     DIR            plain directory name in the repository root; default "secrets" (init-secrets.sh passes it)
#     --renew NAME   delete and reissue one leaf (backend, nginx-client, redis, minio); the CA is unchanged
#     --check        print notAfter for every certificate and check purpose (EKU), names (SAN) and the chain; exit 1 if a
#                    leaf expires within 30 days, fails `openssl verify -CAfile ca.crt`, lacks an EKU, has the wrong
#                    EKU (only backend and nginx-client may carry clientAuth) or lacks its SAN; warns when the CA
#                    expires before a leaf (put this in the monthly ops check)
# Output (git-ignored): DIR/tls/internal/{ca.crt, ca.key, <leaf>.crt, <leaf>.key}
#   CA    "SecureLearn Internal Service CA": ECDSA P-384, 5 years, pathlen:0. Separate from the Postgres CA.
#   Leaf  ECDSA P-256, 397 days:
#           backend       SAN backend, localhost, 127.0.0.1   serverAuth + clientAuth (own loopback healthcheck)
#           nginx-client  SAN nginx                           clientAuth only
#           redis         SAN redis, localhost, 127.0.0.1     serverAuth only
#           minio         SAN minio, localhost, 127.0.0.1     serverAuth only (WP7c)
# Only the two clientAuth leaves are accepted by gunicorn's CERT_REQUIRED check as client certificates.
# An existing ca.crt is NEVER overwritten. If ca.crt exists but ca.key does not (the key was moved offline, as production
# should), no CA is created and a missing or renewed leaf cannot be issued: mount ca.key back to issue leaves.
# A renewed leaf only takes effect when its container is recreated (see docs/ops/key-rotation.md).
set -eu
export MSYS_NO_PATHCONV=1   # Git Bash on Windows would otherwise rewrite -subj "/CN=..."
cd "$(dirname "$0")/../.."

S=secrets
MODE=create
RENEW=""
while [ $# -gt 0 ]; do
  case "$1" in
    --check) MODE=check ;;
    --renew)
      [ $# -ge 2 ] || { echo "gen-internal-certs.sh: --renew needs a name" >&2; exit 2; }
      MODE=renew; RENEW="$2"; shift ;;
    -*) echo "gen-internal-certs.sh: unknown option $1" >&2; exit 2 ;;
    *) S="$1" ;;
  esac
  shift
done
case "$S" in
  ''|.*|*[!A-Za-z0-9_-]*) echo "gen-internal-certs.sh: directory must be a plain name in the repository root" >&2; exit 2 ;;
esac
case "$RENEW" in
  backend|nginx-client|redis|minio) ;;
  '') [ "$MODE" != renew ] || { echo "gen-internal-certs.sh: --renew needs a name" >&2; exit 2; } ;;
  *) echo "gen-internal-certs.sh: unknown certificate '$RENEW' (backend, nginx-client, redis, minio)" >&2; exit 2 ;;
esac
dir="$S/tls/internal"
LEAVES="backend nginx-client redis minio"

# Expected SAN entry and clientAuth permission per leaf (the check and the issue step share these).
san_token() { case "$1" in backend) echo "DNS:backend";; nginx-client) echo "DNS:nginx";; redis) echo "DNS:redis";; minio) echo "DNS:minio";; esac; }
may_be_client() { case "$1" in backend|nginx-client) return 0 ;; *) return 1 ;; esac; }
SERVER_EKU="TLS Web Server Authentication"
CLIENT_EKU="TLS Web Client Authentication"

# verify_leaf NAME: chain, key pair and (for the caller) nothing else; prints a reason on failure.
verify_leaf() {
  openssl verify -CAfile "$dir/ca.crt" "$dir/$1.crt" >/dev/null 2>&1 || { echo "$1 does not verify against ca.crt"; return 1; }
  a="$(openssl x509 -in "$dir/$1.crt" -noout -pubkey 2>/dev/null)"
  b="$(openssl pkey -in "$dir/$1.key" -pubout 2>/dev/null)"
  [ -n "$a" ] && [ "$a" = "$b" ] || { echo "$1.key does not match $1.crt"; return 1; }
}

if [ "$MODE" = check ]; then
  [ -s "$dir/ca.crt" ] || { echo "FAIL: $dir/ca.crt is missing" >&2; exit 1; }
  rc=0
  printf '%-14s %s\n' ca "$(openssl x509 -in "$dir/ca.crt" -noout -enddate)"
  openssl x509 -in "$dir/ca.crt" -noout -checkend 2592000 >/dev/null || { echo "FAIL: ca expires within 30 days" >&2; rc=1; }
  ca_end="$(date -d "$(openssl x509 -in "$dir/ca.crt" -noout -enddate | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
  for n in $LEAVES; do
    if [ ! -s "$dir/$n.crt" ]; then echo "FAIL: $dir/$n.crt is missing" >&2; rc=1; continue; fi
    printf '%-14s %s\n' "$n" "$(openssl x509 -in "$dir/$n.crt" -noout -enddate)"
    openssl x509 -in "$dir/$n.crt" -noout -checkend 2592000 >/dev/null || { echo "FAIL: $n expires within 30 days" >&2; rc=1; }
    if why="$(verify_leaf "$n")"; then :; else echo "FAIL: $why" >&2; rc=1; fi
    eku="$(openssl x509 -in "$dir/$n.crt" -noout -ext extendedKeyUsage 2>/dev/null || true)"
    if [ -z "$eku" ]; then
      echo "FAIL: $n has no extendedKeyUsage" >&2; rc=1
    else
      case "$eku" in *"$SERVER_EKU"*) has_server=1 ;; *) has_server=0 ;; esac
      case "$eku" in *"$CLIENT_EKU"*) has_client=1 ;; *) has_client=0 ;; esac
      if [ "$n" = nginx-client ]; then
        [ "$has_client" = 1 ] && [ "$has_server" = 0 ] || { echo "FAIL: $n must be clientAuth only" >&2; rc=1; }
      else
        [ "$has_server" = 1 ] || { echo "FAIL: $n lacks serverAuth" >&2; rc=1; }
        if may_be_client "$n"; then [ "$has_client" = 1 ] || { echo "FAIL: $n lacks clientAuth" >&2; rc=1; }
        else [ "$has_client" = 0 ] || { echo "FAIL: $n must not carry clientAuth" >&2; rc=1; }; fi
      fi
    fi
    san="$(openssl x509 -in "$dir/$n.crt" -noout -ext subjectAltName 2>/dev/null || true)"
    case "$san" in *"$(san_token "$n")"*) ;; *) echo "FAIL: $n lacks SAN $(san_token "$n")" >&2; rc=1 ;; esac
    leaf_end="$(date -d "$(openssl x509 -in "$dir/$n.crt" -noout -enddate | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
    if [ "$ca_end" -gt 0 ] && [ "$leaf_end" -gt "$ca_end" ]; then echo "WARN: the CA expires before $n does" >&2; fi
  done
  [ "$rc" -eq 0 ] && echo "Internal certificates OK in $dir"
  exit "$rc"
fi

# ca.key without ca.crt: a half-deleted CA. Creating a new CA here would orphan the old key and silently change the
# trust root, so refuse before touching anything.
if [ -s "$dir/ca.key" ] && [ ! -s "$dir/ca.crt" ]; then
  echo "gen-internal-certs.sh: $dir/ca.key exists but ca.crt is missing; restore ca.crt (or remove ca.key on purpose) first" >&2
  exit 1
fi

mkdir -p "$dir"; chmod 700 "$S" "$S/tls" "$dir" 2>/dev/null || true
umask 077

if [ ! -s "$dir/ca.crt" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -days 1825 -nodes \
    -keyout "$dir/ca.key" -out "$dir/ca.crt" -subj "/CN=SecureLearn Internal Service CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi
HAVE_CA_KEY=0; [ -s "$dir/ca.key" ] && HAVE_CA_KEY=1

# leaf STEM CN SAN EKU: created only when its .key or .crt is missing.
leaf() {
  if [ -s "$dir/$1.key" ] && [ -s "$dir/$1.crt" ]; then return 0; fi
  if [ "$HAVE_CA_KEY" -ne 1 ]; then
    echo "gen-internal-certs.sh: ca.key is offline; mount it to issue leaves ($1 needs issuing)" >&2
    exit 1
  fi
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/$1.key" -out "$dir/$1.csr" -subj "/CN=$2" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=%s\nextendedKeyUsage=%s\n' \
    "$3" "$4" > "$dir/$1.ext"
  openssl x509 -req -in "$dir/$1.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -sha256 -days 397 -out "$dir/$1.crt" -extfile "$dir/$1.ext" 2>/dev/null
  rm -f "$dir/$1.csr" "$dir/$1.ext"
}

if [ "$MODE" = renew ]; then
  # Refuse before deleting anything: without ca.key the old leaf could not be replaced.
  [ "$HAVE_CA_KEY" -eq 1 ] || { echo "gen-internal-certs.sh: ca.key is offline; mount it to issue leaves" >&2; exit 1; }
  rm -f "$dir/$RENEW.key" "$dir/$RENEW.crt"
fi
leaf backend      backend "DNS:backend,DNS:localhost,IP:127.0.0.1" "serverAuth,clientAuth"
leaf nginx-client nginx   "DNS:nginx"                              "clientAuth"
leaf redis        redis   "DNS:redis,DNS:localhost,IP:127.0.0.1"   "serverAuth"
leaf minio        minio   "DNS:minio,DNS:localhost,IP:127.0.0.1"   "serverAuth"
rm -f "$dir"/*.csr "$dir"/*.ext "$dir"/*.srl

# Every leaf must chain to ca.crt and match its key, whether it was just issued or already existed.
bad=0
for n in $LEAVES; do
  if why="$(verify_leaf "$n")"; then :; else echo "gen-internal-certs.sh: $why" >&2; bad=1; fi
done
[ "$bad" -eq 0 ] || exit 1

# Compose bind-mounts file secrets with host permissions; the containers run as uids 10001, 101, 999 and 65532.
# The directory stays 700 (the same accepted pattern as gen-pg-certs.sh). ca.key is mounted nowhere.
chmod 644 "$dir/ca.crt" "$dir"/backend.* "$dir"/nginx-client.* "$dir"/redis.* "$dir"/minio.*
[ "$HAVE_CA_KEY" -eq 1 ] && chmod 600 "$dir/ca.key"
echo "Internal TLS material ready in $dir"
