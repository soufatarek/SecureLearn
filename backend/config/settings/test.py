"""Test settings. Uses Postgres when DB_HOST is set (docker compose), else SQLite.

Postgres-only tests (RLS, insert-only triggers) are skipped on SQLite.
"""

from .base import *  # noqa: F401,F403

DEBUG = False
SECRET_KEY = "test-only-secret-key-not-for-production-0123456789abcdef"  # nosec - test settings only
PASSWORD_HASHERS = ["apps.core.testing.FastArgon2PasswordHasher"]
HIBP_ENABLED = False
LOGIN_BACKOFF_BASE_SECONDS = 0  # exponential backoff (D30) off by default; the limiter tests turn it on
MFA_REQUIRED_FOR_STAFF = False  # the world fixture's staff have no factors; enforcement has its own test
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
CLIENT_IP_HEADER = "REMOTE_ADDR"
EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
CELERY_TASK_ALWAYS_EAGER = True
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
# Deterministic test-only keys (32 ASCII bytes each, base64). Never used outside tests.
FIELD_ENCRYPTION_KEYS = "test1:dGVzdC1rZXktMzItYnl0ZXMtZm9yLXRlc3RzLW9ubHk=,test0:b2xkLWtleS0zMi1ieXRlcy1mb3ItdGVzdHMtb25seSE="
FIELD_ENCRYPTION_ACTIVE_KEY = "test1"
REST_FRAMEWORK = {**REST_FRAMEWORK, "DEFAULT_THROTTLE_CLASSES": []}  # noqa: F405
# One connection in tests: audit entries share the test transaction (rolled back per test).
DATABASES = {"default": DATABASES["default"]}  # noqa: F405
AUDIT_DB_ALIAS = "default"
