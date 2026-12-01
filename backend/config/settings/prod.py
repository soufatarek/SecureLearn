"""Production. Fails closed if required secrets/config are missing."""

import os
import re
from urllib.parse import urlsplit

from django.core.exceptions import ImproperlyConfigured

from apps.core.secrets import env_bool, get_secret

from .base import *  # noqa: F401,F403
from .base import (
    ALLOWED_HOSTS,
    CSRF_TRUSTED_ORIGINS,
    DB_HOST,
    FIELD_ENCRYPTION_KEYS,
    FRONTEND_ORIGIN,
    REDIS_HOST,
    TRUSTED_PROXY_IPS,
    TURNSTILE_ALLOW_TEST_CONFIG,
    TURNSTILE_DISABLED,
    TURNSTILE_EXPECTED_HOSTNAMES,
    TURNSTILE_SECRET_KEY,
    WEBAUTHN_RP_ID,
)

DEBUG = False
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
