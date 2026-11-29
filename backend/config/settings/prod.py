"""Production. Fails closed if required secrets/config are missing."""

import re

from django.core.exceptions import ImproperlyConfigured

from apps.core.secrets import get_secret

from .base import *  # noqa: F401,F403
from .base import (
    ALLOWED_HOSTS,
    CSRF_TRUSTED_ORIGINS,
    DB_HOST,
    FIELD_ENCRYPTION_KEYS,
    REDIS_HOST,
    TRUSTED_PROXY_IPS,
    TURNSTILE_ALLOW_TEST_CONFIG,
    TURNSTILE_DISABLED,
    TURNSTILE_EXPECTED_HOSTNAMES,
    TURNSTILE_SECRET_KEY,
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

# __Host- prefix: Secure, Path=/, no Domain attribute.
SESSION_COOKIE_NAME = "__Host-sl_session"
CSRF_COOKIE_NAME = "__Host-sl_csrf"
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True
