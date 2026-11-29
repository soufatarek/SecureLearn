"""Local development. Plain HTTP on localhost, so Secure cookies and __Host- names are off."""

from django.core.management.utils import get_random_secret_key

from .base import *  # noqa: F401,F403
from .base import SECRET_KEY as _BASE_SECRET

DEBUG = True
SECRET_KEY = _BASE_SECRET or get_random_secret_key()  # ephemeral if unset: sessions reset on restart

SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
SECURE_HSTS_SECONDS = 0
CSRF_TRUSTED_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8080"]
CLIENT_IP_HEADER = "REMOTE_ADDR"
EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"
HIBP_ENABLED = False
