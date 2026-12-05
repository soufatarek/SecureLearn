"""Production. Fails closed if required secrets/config are missing."""

import os
import re
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from django.core.exceptions import ImproperlyConfigured

from apps.core.secrets import env_bool, get_secret

from .base import *  # noqa: F401,F403
from .base import (
    ALLOWED_HOSTS,
    AV_SCANNER,
    CLAMAV_HOST,
    CSRF_TRUSTED_ORIGINS,
    DATABASES,
    DB_HOST,
    FIELD_ENCRYPTION_KEYS,
    FRONTEND_ORIGIN,
    JWT_ACCESS_TTL_SECONDS,
    JWT_PREVIOUS_PUBLIC_KEYS,
    JWT_SIGNING_KEY,
    REDIS_HOST,
    REDIS_TLS,
    REDIS_TLS_CA_FILE,
    SUBMISSION_UPLOAD_ROOT,
    TRANSCRIPT_PREVIOUS_PUBLIC_KEYS,
    TRANSCRIPT_SIGNING_KEY,
    TRUSTED_PROXY_IPS,
    TURNSTILE_ALLOW_TEST_CONFIG,
    TURNSTILE_DISABLED,
    TURNSTILE_EXPECTED_HOSTNAMES,
    TURNSTILE_SECRET_KEY,
    WEBAUTHN_RP_ID,
)

DEBUG = False
DEMO_TOOLS_ENABLED = False  # literal on purpose (D39): never read from the environment
SECRET_KEY = get_secret("DJANGO_SECRET_KEY", required=True)

_required = {
    "DB_HOST": DB_HOST,
    "REDIS_HOST": REDIS_HOST,
    "FIELD_ENCRYPTION_KEYS": FIELD_ENCRYPTION_KEYS,
    "DJANGO_ALLOWED_HOSTS": ALLOWED_HOSTS,
    "DJANGO_CSRF_TRUSTED_ORIGINS": CSRF_TRUSTED_ORIGINS,
    "TRUSTED_PROXY_IPS": TRUSTED_PROXY_IPS,  # else every client shares the proxy IP (throttles, audit log)
}
if not TURNSTILE_DISABLED:
    # Login CAPTCHA must not be silently off: a missing secret is a startup error.
    # Deliberate opt-out only via TURNSTILE_DISABLED=true (logged at startup, flagged by check --deploy).
    _required["TURNSTILE_SECRET_KEY"] = TURNSTILE_SECRET_KEY
    _required["TURNSTILE_EXPECTED_HOSTNAMES"] = TURNSTILE_EXPECTED_HOSTNAMES
for _name, _value in _required.items():
    if not _value:
        raise ImproperlyConfigured(f"{_name} must be set in production")

# Internal transport (D42): Redis over TLS verified against the internal CA, Postgres over verify-full.
if not REDIS_TLS:
    raise ImproperlyConfigured("REDIS_TLS must be true in production (D42)")
if not REDIS_TLS_CA_FILE or not os.path.isfile(REDIS_TLS_CA_FILE):
    raise ImproperlyConfigured("REDIS_TLS_CA_FILE must name the internal CA file")
_db_options = DATABASES["default"].get("OPTIONS", {})
if _db_options.get("sslmode") != "verify-full" or not _db_options.get("sslrootcert"):
    raise ImproperlyConfigured("DB_SSLMODE must be verify-full with DB_SSLROOTCERT in production")

if not TURNSTILE_DISABLED and not TURNSTILE_ALLOW_TEST_CONFIG:
    # Cloudflare's test secrets pass or fail every token, and its test hostname is example.com.
    if re.fullmatch(r"[123]x0+AA", TURNSTILE_SECRET_KEY):
        raise ImproperlyConfigured("TURNSTILE_SECRET_KEY must not be a Cloudflare test secret in production")
    _label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    for _host in TURNSTILE_EXPECTED_HOSTNAMES:
        if _host == "example.com" or len(_host) > 253 or not re.fullmatch(rf"{_label}(?:\.{_label})*", _host):
            raise ImproperlyConfigured(
                "TURNSTILE_EXPECTED_HOSTNAMES must list real bare hostnames (no example.com, scheme, port or path)")

# WebAuthn RP ID / public origin: must be explicit (base.py defaults to localhost), https, and consistent.
for _name in ("WEBAUTHN_RP_ID", "FRONTEND_ORIGIN"):
    if not os.environ.get(_name, "").strip():
        raise ImproperlyConfigured(f"{_name} must be set explicitly in production")
_DNS_NAME = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"


def _bad_host(h):  # not a lowercase DNS name, or IP-like (numeric last label); WebAuthn forbids IP RP IDs
    return len(h) > 253 or not re.fullmatch(_DNS_NAME, h) or h.rsplit(".", 1)[-1].isdigit()


_origin = urlsplit(FRONTEND_ORIGIN)
try:
    _port = _origin.port
except ValueError:
    _port = -1
_ohost = _origin.hostname or ""
_canonical = "https://" + _ohost + (f":{_port}" if _port not in (None, 443) else "")
if _origin.scheme != "https" or _port == -1 or _bad_host(_ohost) or FRONTEND_ORIGIN not in (_canonical, _canonical + "/"):
    raise ImproperlyConfigured(
        "FRONTEND_ORIGIN must be a canonical lowercase https origin (host, optional non-443 port; no path or whitespace)")
FRONTEND_ORIGIN = _canonical  # one spelling for WebAuthn expected_origin (exact string match) and emailed links
if _bad_host(WEBAUTHN_RP_ID) or (WEBAUTHN_RP_ID != _ohost and not _ohost.endswith("." + WEBAUTHN_RP_ID)):
    raise ImproperlyConfigured("WEBAUTHN_RP_ID must be a DNS name equal to the FRONTEND_ORIGIN host or a parent domain of it")
if not env_bool("ALLOW_LOCALHOST_ORIGIN", False):
    for _h in (WEBAUTHN_RP_ID, _ohost):
        if "." not in _h or _h == "localhost" or _h.endswith(".localhost"):
            raise ImproperlyConfigured("WEBAUTHN_RP_ID and FRONTEND_ORIGIN must be a real public domain, not localhost")

# __Host- prefix: Secure, Path=/, no Domain attribute.
SESSION_COOKIE_NAME = "__Host-sl_session"
CSRF_COOKIE_NAME = "__Host-sl_csrf"
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True

# Access-token signing key (D32): required, and it must be an Ed25519 private key. The key is never logged.
if not JWT_SIGNING_KEY:
    raise ImproperlyConfigured("JWT_SIGNING_KEY must be set in production")
try:
    _jwt_key = serialization.load_pem_private_key(JWT_SIGNING_KEY.encode("ascii"), password=None)
except (ValueError, TypeError, UnicodeEncodeError):
    raise ImproperlyConfigured("JWT_SIGNING_KEY must be a PEM-encoded PKCS#8 Ed25519 private key") from None
if not isinstance(_jwt_key, Ed25519PrivateKey):
    raise ImproperlyConfigured("JWT_SIGNING_KEY must be an Ed25519 private key")
del _jwt_key
# Rotation bundle: every PEM block must load as an Ed25519 public key, and nothing else may be in it.
_prev_blocks = re.findall(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", JWT_PREVIOUS_PUBLIC_KEYS or "", re.S)
if re.sub(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", "", JWT_PREVIOUS_PUBLIC_KEYS or "", flags=re.S).strip():
    raise ImproperlyConfigured("JWT_PREVIOUS_PUBLIC_KEYS must contain only PEM public keys")
for _block in _prev_blocks:
    try:
        _public = serialization.load_pem_public_key(_block.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        raise ImproperlyConfigured("JWT_PREVIOUS_PUBLIC_KEYS holds a block that is not a PEM public key") from None
    if not isinstance(_public, Ed25519PublicKey):
        raise ImproperlyConfigured("JWT_PREVIOUS_PUBLIC_KEYS must hold Ed25519 public keys only")
if not 60 <= JWT_ACCESS_TTL_SECONDS <= 900:
    raise ImproperlyConfigured("JWT_ACCESS_TTL_SECONDS must be between 60 and 900 in production")
REFRESH_COOKIE_NAME = "__Host-refresh_token"
REFRESH_COOKIE_SECURE = True

# Transcript signing key (D36): required for the processes that issue transcripts (the backend). The worker and
# the migrate job do not mount it and set REQUIRE_TRANSCRIPT_SIGNING_KEY=false; whenever a key IS present it
# must be Ed25519 and must not be the JWT key (compared by public key, so a re-encoded copy is caught too).
if TRANSCRIPT_SIGNING_KEY:
    try:
        _transcript_key = serialization.load_pem_private_key(TRANSCRIPT_SIGNING_KEY.encode("ascii"), password=None)
    except (ValueError, TypeError, UnicodeEncodeError):
        raise ImproperlyConfigured(
            "TRANSCRIPT_SIGNING_KEY must be a PEM-encoded PKCS#8 Ed25519 private key") from None
    if not isinstance(_transcript_key, Ed25519PrivateKey):
        raise ImproperlyConfigured("TRANSCRIPT_SIGNING_KEY must be an Ed25519 private key")
    _raw = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    _jwt_loaded = serialization.load_pem_private_key(JWT_SIGNING_KEY.encode("ascii"), password=None)
    if _transcript_key.public_key().public_bytes(*_raw) == _jwt_loaded.public_key().public_bytes(*_raw):
        raise ImproperlyConfigured("TRANSCRIPT_SIGNING_KEY must differ from JWT_SIGNING_KEY")
    _own_public = _transcript_key.public_key().public_bytes(*_raw)
    del _transcript_key, _jwt_loaded
else:
    _own_public = None
    if env_bool("REQUIRE_TRANSCRIPT_SIGNING_KEY", True):
        raise ImproperlyConfigured("TRANSCRIPT_SIGNING_KEY must be set in production")
# Rotation bundle (M2): only Ed25519 PUBLIC keys; a retired key may be neither the live JWT public key nor the
# current transcript key. Validated in every process (the worker has the bundle's checks too, but no key).
_tprev_text = TRANSCRIPT_PREVIOUS_PUBLIC_KEYS or ""
if re.sub(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", "", _tprev_text, flags=re.S).strip():
    raise ImproperlyConfigured("TRANSCRIPT_PREVIOUS_PUBLIC_KEYS must contain only PEM public keys")
_jwt_pub_now = serialization.load_pem_private_key(JWT_SIGNING_KEY.encode("ascii"), password=None).public_key()
for _block in re.findall(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", _tprev_text, re.S):
    try:
        _public = serialization.load_pem_public_key(_block.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        raise ImproperlyConfigured("TRANSCRIPT_PREVIOUS_PUBLIC_KEYS holds a block that is not a PEM public key") from None
    if not isinstance(_public, Ed25519PublicKey):
        raise ImproperlyConfigured("TRANSCRIPT_PREVIOUS_PUBLIC_KEYS must hold Ed25519 public keys only")
    _raw_pub = _public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if _raw_pub == _jwt_pub_now.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw):
        raise ImproperlyConfigured("TRANSCRIPT_PREVIOUS_PUBLIC_KEYS must not contain the JWT public key")
    if _raw_pub == _own_public:
        raise ImproperlyConfigured("TRANSCRIPT_PREVIOUS_PUBLIC_KEYS must not contain the current transcript key")

# Coursework uploads (WP2, D34): an absolute storage root, a real scanner. The in-process fake is test-only.
if not SUBMISSION_UPLOAD_ROOT.is_absolute():
    raise ImproperlyConfigured("SUBMISSION_UPLOAD_ROOT must be an absolute path in production")
if not CLAMAV_HOST:
    raise ImproperlyConfigured("CLAMAV_HOST must be set in production")
if AV_SCANNER != "apps.assessment.services.av.ClamdScanner":
    raise ImproperlyConfigured("AV_SCANNER must be apps.assessment.services.av.ClamdScanner in production")
