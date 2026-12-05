"""Local development. Plain HTTP on localhost, so Secure cookies and __Host- names are off."""

import logging

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.core.management.utils import get_random_secret_key

from .base import *  # noqa: F401,F403
from .base import JWT_SIGNING_KEY as _BASE_JWT_KEY
from .base import SECRET_KEY as _BASE_SECRET

DEBUG = True
DEMO_TOOLS_ENABLED = True  # D39
SECRET_KEY = _BASE_SECRET or get_random_secret_key()  # ephemeral if unset: sessions reset on restart

SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
SECURE_HSTS_SECONDS = 0
CSRF_TRUSTED_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8080"]
CLIENT_IP_HEADER = "REMOTE_ADDR"
EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"
HIBP_ENABLED = False

# Access-token signing key: ephemeral if unset (tokens stop working on restart; users sign in again).
if _BASE_JWT_KEY:
    JWT_SIGNING_KEY = _BASE_JWT_KEY
else:
    JWT_SIGNING_KEY = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")
    logging.getLogger("securelearn.security").warning("JWT_SIGNING_KEY not set: using an ephemeral dev key")
from .base import TRANSCRIPT_SIGNING_KEY as _BASE_TRANSCRIPT_KEY  # noqa: E402

if _BASE_TRANSCRIPT_KEY:
    TRANSCRIPT_SIGNING_KEY = _BASE_TRANSCRIPT_KEY
else:
    TRANSCRIPT_SIGNING_KEY = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")
    logging.getLogger("securelearn.security").warning("TRANSCRIPT_SIGNING_KEY not set: using an ephemeral dev key")
REFRESH_COOKIE_NAME = "sl_refresh"  # no __Host- prefix on plain HTTP
REFRESH_COOKIE_SECURE = False
