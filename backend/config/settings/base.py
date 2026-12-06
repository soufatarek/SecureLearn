"""Base settings shared by every environment. Secure by default.

Environment-specific overrides live in dev.py / prod.py / test.py. Secrets are
read through apps.core.secrets.get_secret (Docker secrets, env, Vault-ready).
"""

from __future__ import annotations

import ipaddress
import os
import ssl
from pathlib import Path

from celery.schedules import crontab
from csp.constants import NONE
from django.core.exceptions import ImproperlyConfigured

from apps.core.secrets import env_bool, env_list, get_secret

BASE_DIR = Path(__file__).resolve().parent.parent.parent

# --- Core -------------------------------------------------------------------
DEBUG = False  # never on unless dev.py sets it explicitly
SECRET_KEY = get_secret("DJANGO_SECRET_KEY")  # prod.py makes it required
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "rest_framework",
    "csp",
    # Project apps (order matters only for migrations dependencies; see SPEC)
    "apps.core",
    "apps.accounts",
    "apps.rbac",
    "apps.academics",
    "apps.delivery",
    "apps.assessment",
    "apps.audit",
    "apps.privacy",
    "apps.records",
    "apps.administration",
]

MIDDLEWARE = [
    "apps.core.middleware.RequestIDMiddleware",
    "apps.core.middleware.BodySizeLimitMiddleware",
    "apps.audit.services.AuditFlushMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "csp.middleware.CSPMiddleware",
    "apps.core.middleware.SecurityHeadersMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "apps.accounts.middleware.SessionPolicyMiddleware",
    "apps.core.middleware.QueryParamAllowlistMiddleware",
    "apps.core.middleware.DatabaseUserContextMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

TEMPLATES: list = []  # JSON API only; no server-rendered templates

AUTH_USER_MODEL = "accounts.User"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LANGUAGE_CODE = "en-gb"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# --- Database -----------------------------------------------------------------
# lms_app (DML only, subject to RLS) at runtime; lms_migrate only for migrations.
DB_HOST = os.environ.get("DB_HOST")


def _db_conn_max_age() -> int:
    raw = os.environ.get("DB_CONN_MAX_AGE", "60").strip()
    try:
        value = int(raw)
    except ValueError:
        raise ImproperlyConfigured("DB_CONN_MAX_AGE must be an integer number of seconds") from None
    if not 0 <= value <= 3600:
        # Bounded sanity range only. Django checks connection age just at request start/finish, so an idle thread keeps
        # its connection until the worker is recycled (gunicorn max_requests=2000); see docs/ops/deploy.md.
        raise ImproperlyConfigured("DB_CONN_MAX_AGE must be between 0 and 3600")
    return value


if DB_HOST:
    _db = {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": DB_HOST,
        "PORT": os.environ.get("DB_PORT", "5432"),
        "NAME": os.environ.get("DB_NAME", "securelearn"),
        "USER": os.environ.get("DB_USER", "lms_app"),
        "PASSWORD": get_secret("DB_PASSWORD", ""),
        # Persistent connections (seconds). With 0, every request paid a new TCP + TLS (verify-full) + SCRAM handshake
        # and a forked Postgres backend (docs/evidence/loadtest/2026-12-06/RESULTS.md). The RLS GUC is session-scoped,
        # so DatabaseUserContextMiddleware resets it on every request, anonymous ones included (apps/core/db.py).
        # DB_CONN_MAX_AGE=0 restores one connection per request.
        "CONN_MAX_AGE": _db_conn_max_age(),
        "CONN_HEALTH_CHECKS": True,  # a connection dropped by Postgres (restart, timeout) is replaced, not reused
        "OPTIONS": {
            "sslmode": os.environ.get("DB_SSLMODE", "prefer"),
            **({"sslrootcert": os.environ["DB_SSLROOTCERT"]} if os.environ.get("DB_SSLROOTCERT") else {}),
        },
        "ATOMIC_REQUESTS": True,
    }
    DATABASES = {
        "default": _db,
        # Separate connection so DENIED/ERROR audit entries survive a request rollback.
        "audit": {**_db, "ATOMIC_REQUESTS": False},
    }
    AUDIT_DB_ALIAS = "audit"
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
            "ATOMIC_REQUESTS": True,
        }
    }
    AUDIT_DB_ALIAS = "default"  # SQLite cannot take a second concurrent writer

# --- Cache, sessions, Celery -------------------------------------------------
REDIS_HOST = os.environ.get("REDIS_HOST")
REDIS_PASSWORD = get_secret("REDIS_PASSWORD", "")
# Internal transport (D42): Redis is TLS 1.3 only in production; prod.py refuses REDIS_TLS=false.
REDIS_TLS = env_bool("REDIS_TLS", False)
REDIS_TLS_CA_FILE = os.environ.get("REDIS_TLS_CA_FILE", "")
if REDIS_HOST:
    _auth = f":{REDIS_PASSWORD}@" if REDIS_PASSWORD else ""
    _scheme = "rediss" if REDIS_TLS else "redis"
    REDIS_URL = f"{_scheme}://{_auth}{REDIS_HOST}:{os.environ.get('REDIS_PORT', '6379')}"
    _redis_tls = {"ssl_cert_reqs": "required", "ssl_ca_certs": REDIS_TLS_CA_FILE,
                  "ssl_check_hostname": True, "ssl_min_version": ssl.TLSVersion.TLSv1_3} if REDIS_TLS else {}
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.redis.RedisCache",
            "LOCATION": f"{REDIS_URL}/0",
            "OPTIONS": dict(_redis_tls),
        }
    }
    CELERY_BROKER_URL = f"{REDIS_URL}/1"
    if REDIS_TLS:
        CELERY_BROKER_USE_SSL = {**_redis_tls, "ssl_cert_reqs": ssl.CERT_REQUIRED}
else:
    REDIS_URL = None
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    CELERY_BROKER_URL = "memory://"
CELERY_TASK_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_RESULT_BACKEND = None
CELERY_TASK_ALWAYS_EAGER = False
CELERY_BEAT_SCHEDULE = {
    "audit-chain-anchor-hourly": {
        "task": "audit.anchor_audit_chain",
        "schedule": crontab(minute=0),
    },
    "privacy-retention-daily": {  # SPEC 8.7: anonymise graduates after RETENTION_YEARS
        "task": "privacy.retention_anonymise",
        "schedule": crontab(minute=30, hour=3),
        "options": {"expires": 6 * 3600},
    },
    "assessment-rescan-pending": {  # WP2: files still PENDING after a scanner outage or lost task
        "task": "assessment.rescan_pending",
        "schedule": crontab(minute="*/10"),
        "options": {"expires": 9 * 60},
    },
}
RETENTION_YEARS = int(os.environ.get("RETENTION_YEARS", "6"))
if RETENTION_YEARS < 6:  # legal floor, mirrors apps.privacy.services.MIN_RETENTION_YEARS
    raise ImproperlyConfigured("RETENTION_YEARS must be at least 6.")
RETENTION_MAX_PER_RUN = int(os.environ.get("RETENTION_MAX_PER_RUN", "100"))  # larger runs abort untouched

SESSION_ENGINE = "django.contrib.sessions.backends.cache"
SESSION_COOKIE_NAME = "sl_session"
SESSION_COOKIE_AGE = 15 * 60  # 15 idle minutes (SRS M06-06, D29)...
SESSION_SAVE_EVERY_REQUEST = True  # ...sliding window
SESSION_ABSOLUTE_TIMEOUT_SECONDS = 8 * 60 * 60  # 8 h absolute (D29); enforced by SessionPolicyMiddleware
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Strict"
SESSION_COOKIE_SECURE = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = True

# --- Access JWT + rotating refresh cookie (D32, D33) --------------------------
JWT_SIGNING_KEY = get_secret("JWT_SIGNING_KEY")  # PEM, Ed25519 private key (PKCS#8); prod.py makes it required
JWT_PREVIOUS_PUBLIC_KEYS = get_secret("JWT_PREVIOUS_PUBLIC_KEYS", "")  # optional PEM bundle (key rotation)
JWT_ISSUER = (os.environ.get("JWT_ISSUER") or os.environ.get("FRONTEND_ORIGIN", "https://localhost:8443")).rstrip("/")
JWT_AUDIENCE = "securelearn-api"
JWT_ACCESS_TTL_SECONDS = int(os.environ.get("JWT_ACCESS_TTL_SECONDS", "600"))
JWT_LEEWAY_SECONDS = 10
REFRESH_COOKIE_NAME = "__Host-refresh_token"
REFRESH_COOKIE_SECURE = True
REFRESH_REUSE_GRACE_SECONDS = 30  # a rotated token presented again within this window is a benign retry (D32)
# Ed25519 key that signs issued transcripts (D36). Separate from the JWT key; prod.py requires it (backend only).
TRANSCRIPT_SIGNING_KEY = get_secret("TRANSCRIPT_SIGNING_KEY")
# Optional PEM bundle of retired transcript PUBLIC keys: old PDFs keep verifying after a rotation (docs/ops/key-rotation.md).
TRANSCRIPT_PREVIOUS_PUBLIC_KEYS = get_secret("TRANSCRIPT_PREVIOUS_PUBLIC_KEYS", "")
JWT_DENY_AFTER_COMMIT = True  # test.py turns this off: the test transaction never commits
DEVICE_BINDING_IPV4_PREFIX = 24
DEVICE_BINDING_IPV6_PREFIX = 56

CSRF_COOKIE_NAME = "sl_csrf"
CSRF_COOKIE_HTTPONLY = True  # SPA fetches the token from GET /api/v1/csrf/ and keeps it in memory
CSRF_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_SECURE = True
CSRF_HEADER_NAME = "HTTP_X_CSRFTOKEN"
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")
CSRF_FAILURE_VIEW = "apps.core.views.csrf_failure"

# --- Passwords (NIST SP 800-63B) ----------------------------------------------
PASSWORD_HASHERS = [
    "apps.accounts.hashers.SecureLearnArgon2PasswordHasher",  # Argon2id m=64 MiB, t=3, p=4 (D28)
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",  # verify-only fallback; upgraded on login
]
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "apps.accounts.validators.MaximumLengthValidator", "OPTIONS": {"max_length": 256}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    {"NAME": "apps.accounts.validators.PwnedPasswordValidator"},
]
HIBP_ENABLED = env_bool("HIBP_ENABLED", True)
HIBP_TIMEOUT_SECONDS = 3

AUTHENTICATION_BACKENDS = ["django.contrib.auth.backends.ModelBackend"]

# Account lockout policy (implemented by WP1 in apps.accounts.services)
LOGIN_LOCKOUT_THRESHOLD = 5
LOGIN_LOCKOUT_WINDOW_SECONDS = 15 * 60
LOGIN_CAPTCHA_THRESHOLD = 3
LOGIN_BACKOFF_BASE_SECONDS = 1  # attempt limiter (D30): wait base * 2**(n-1) s after the n-th failure
LOGIN_BACKOFF_MAX_SECONDS = 900
# D30 amendment: 5 failures per IP+account pair and per account (with backoff); the IP-only counter is
# threshold-only and much higher so one attacker cannot lock a whole NAT'd campus out.
LOGIN_IP_FAILURE_THRESHOLD = int(os.environ.get("LOGIN_IP_FAILURE_THRESHOLD", "50"))
RESET_REQUESTS_PER_WINDOW = 5  # per account and per IP+account pair
RESET_IP_REQUESTS_PER_WINDOW = int(os.environ.get("RESET_IP_REQUESTS_PER_WINDOW", "50"))
REFRESH_FAILURE_THRESHOLD = 5  # invalid refresh cookies per session family and per IP+family pair
REFRESH_IP_FAILURE_THRESHOLD = int(os.environ.get("REFRESH_IP_FAILURE_THRESHOLD", "50"))  # IP-only, threshold-only
RESET_CONFIRM_FAILURE_THRESHOLD = 5  # invalid/expired tokens per IP
PASSWORD_RESET_TTL_SECONDS = 15 * 60
MFA_PREAUTH_TTL_SECONDS = 5 * 60  # password passed, second factor pending
TURNSTILE_SECRET_KEY = get_secret("TURNSTILE_SECRET_KEY")  # Docker secret turnstile_secret_key / Vault
TURNSTILE_SITE_KEY = os.environ.get("TURNSTILE_SITE_KEY", "")
# Explicit opt-out of the login CAPTCHA. An empty secret never means "disabled": prod.py fails
# closed without a secret unless this is set, and the opt-out is logged/flagged loudly.
# Code deciding whether CAPTCHA applies must use TURNSTILE_ENABLED.
TURNSTILE_DISABLED = env_bool("TURNSTILE_DISABLED", False)
TURNSTILE_ENABLED = bool(TURNSTILE_SECRET_KEY) and not TURNSTILE_DISABLED
# Hostnames a token may have been solved on (siteverify "hostname"). Empty: every token is rejected.
TURNSTILE_EXPECTED_HOSTNAMES = [host.lower() for host in env_list("TURNSTILE_EXPECTED_HOSTNAMES")]
# LOCAL ONLY: lets prod.py accept Cloudflare's test secret and hostname (logged at every start).
TURNSTILE_ALLOW_TEST_CONFIG = env_bool("TURNSTILE_ALLOW_TEST_CONFIG", False)

# Staff (any non-STUDENT grant) must have MFA enabled; ScopedPermission answers 403 "mfa_required".
MFA_REQUIRED_FOR_STAFF = env_bool("MFA_REQUIRED_FOR_STAFF", True)
WEBAUTHN_RP_ID = os.environ.get("WEBAUTHN_RP_ID", "localhost")
WEBAUTHN_RP_NAME = "SecureLearn LMS"
# Public origin of the SPA (WebAuthn origin check, links in emails). No trailing slash.
FRONTEND_ORIGIN = os.environ.get("FRONTEND_ORIGIN", "https://localhost:8443")

# Demo/test tooling (seed_demo, seed_loadtest, mint_loadtest_sessions) refuses to run unless this is True (D39).
# True only in dev.py, test.py and demo.py; prod.py hard-codes False (never from the environment).
DEMO_TOOLS_ENABLED = False

# --- Academic business rules (shared constants) ------------------------------
GRADE_APPEAL_WINDOW_DAYS = 14
PASS_MARK = 40
QUIZ_SUBMIT_GRACE_SECONDS = 30  # network grace after the server-side deadline
EXPORT_MASS_ROW_THRESHOLD = 1000  # exports above this raise a "export.mass" security event

# --- Security headers --------------------------------------------------------
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "no-referrer"  # D27; the SPA overrides per fetch for its own /api/v1 calls
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")  # set only by our nginx
SECURE_SSL_REDIRECT = False  # prod.py turns it on
SECURE_REDIRECT_EXEMPT = [r"^api/v1/health/$"]
PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"

# The API returns JSON only, so its CSP is maximally strict. The SPA's CSP is set by nginx.
CONTENT_SECURITY_POLICY = {
    "DIRECTIVES": {
        "default-src": [NONE],
        "frame-ancestors": [NONE],
        "base-uri": [NONE],
        "form-action": [NONE],
    }
}

# Client IP header set by our nginx (from Cloudflare's CF-Connecting-IP). Never trusted from clients directly.
CLIENT_IP_HEADER = os.environ.get("CLIENT_IP_HEADER", "HTTP_X_REAL_IP")
# The header is honoured only when REMOTE_ADDR is inside one of these networks (our nginx).
# Comma-separated IPs/CIDRs. Empty (default) = never trust the header.
TRUSTED_PROXY_IPS = [ipaddress.ip_network(v.strip(), strict=False)
                     for v in os.environ.get("TRUSTED_PROXY_IPS", "").split(",") if v.strip()]

# --- Request limits ----------------------------------------------------------
DATA_UPLOAD_MAX_MEMORY_SIZE = 1024 * 1024  # 1 MB
MAX_REQUEST_BODY_BYTES = 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 0  # uploads (WP2) always stream to temp files on the /tmp tmpfs, never into memory
DATA_UPLOAD_MAX_NUMBER_FIELDS = 1000

# --- Coursework uploads (WP2, D34) ---------------------------------------------------
# Files live in a Docker volume outside any web root, under a random UUID name with no extension.
SUBMISSION_UPLOAD_ROOT = Path(os.environ.get("SUBMISSION_UPLOAD_ROOT", BASE_DIR / "var" / "uploads"))
SUBMISSION_UPLOAD_MAX_BYTES = 10 * 1024 * 1024
SUBMISSION_UPLOADS_PER_ASSIGNMENT = 5
UPLOAD_PATH_REGEX = r"^/api/v1/assessment/assignments/[0-9a-f-]{36}/files/$"  # the only route above 1 MB
UPLOAD_MAX_REQUEST_BODY_BYTES = SUBMISSION_UPLOAD_MAX_BYTES + 256 * 1024  # file + multipart framing
CLAMAV_HOST = os.environ.get("CLAMAV_HOST", "")  # empty: the scanner is unavailable and files stay PENDING
CLAMAV_PORT = int(os.environ.get("CLAMAV_PORT", "3310"))
CLAMAV_TIMEOUT_SECONDS = 60
AV_SCANNER = "apps.assessment.services.av.ClamdScanner"

# --- DRF ----------------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["apps.core.authentication.SessionBoundJWTAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["apps.rbac.permissions.ScopedPermission"],  # deny by default
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_THROTTLE_CLASSES": [
        "apps.accounts.throttles.ClientIPAnonRateThrottle",
        "apps.accounts.throttles.ClientIPUserRateThrottle",
        "apps.accounts.throttles.ClientIPScopedRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": "30/min",
        "user": "100/min",
        "auth": "10/min",  # login, MFA verify, password reset (throttle_scope = "auth")
        "export": "10/hour",  # report/data exports
        "refresh": "30/min",  # POST /auth/refresh/ (RefreshRateThrottle)
        "message": "20/min",  # private messages and forum posts (throttle_scope = "message")
        "upload": "20/hour",  # coursework uploads (throttle_scope = "upload")
        "verify": "30/hour",  # public transcript verification (throttle_scope = "verify"), per network prefix
    },
    "DEFAULT_PAGINATION_CLASS": "apps.core.pagination.DefaultPagination",
    "PAGE_SIZE": 25,
    "EXCEPTION_HANDLER": "apps.core.exceptions.api_exception_handler",
    "UNAUTHENTICATED_USER": "django.contrib.auth.models.AnonymousUser",
    "TEST_REQUEST_DEFAULT_FORMAT": "json",
}

# --- Field encryption ------------------------------------------------------------
# FIELD_ENCRYPTION_KEYS: "kid1:<base64 32 bytes>,kid2:<base64 32 bytes>" (Docker secret / Vault).
# FIELD_ENCRYPTION_ACTIVE_KEY: kid used for new writes; older kids stay for decryption.
# HMAC key for signed audit-chain anchors (anchor_audit_chain); falls back to SECRET_KEY.
AUDIT_ANCHOR_KEY = get_secret("AUDIT_ANCHOR_KEY")

FIELD_ENCRYPTION_KEY_PROVIDER = "apps.core.crypto.SettingsKeyProvider"
FIELD_ENCRYPTION_KEYS = get_secret("FIELD_ENCRYPTION_KEYS")
FIELD_ENCRYPTION_ACTIVE_KEY = os.environ.get("FIELD_ENCRYPTION_ACTIVE_KEY")

# --- Content rules ------------------------------------------------------------------
# Embedded videos must come from this allow-list (exact host match, https only).
VIDEO_EMBED_ALLOWED_HOSTS = ["www.youtube-nocookie.com", "www.youtube.com", "youtu.be", "player.vimeo.com"]

# --- Email ----------------------------------------------------------------------
EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
EMAIL_HOST = os.environ.get("EMAIL_HOST", "localhost")
EMAIL_PORT = int(os.environ.get("EMAIL_PORT", "587"))
EMAIL_USE_TLS = env_bool("EMAIL_USE_TLS", True)  # false only for the local Mailpit profile; prod overlay pins true
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = get_secret("EMAIL_HOST_PASSWORD", "")
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "no-reply@securelearn.invalid")

# --- Logging (JSON, UTC, request ID, redaction) -------------------------------------
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {
        "context": {"()": "apps.core.logging.RequestContextFilter"},
        "redact": {"()": "apps.core.logging.RedactionFilter"},
    },
    "formatters": {"json": {"()": "apps.core.logging.JSONFormatter"}},
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "json",
            "filters": ["context", "redact"],
        }
    },
    "root": {"handlers": ["console"], "level": LOG_LEVEL},
    "loggers": {
        "django.request": {"level": "WARNING"},
        "django.security": {"level": "INFO"},
        "django.db.backends": {"level": "WARNING"},  # never log SQL params
        "securelearn": {"level": LOG_LEVEL},
        "securelearn.security": {"level": "INFO"},
    },
}
