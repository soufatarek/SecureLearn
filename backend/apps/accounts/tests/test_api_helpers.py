"""Shared helpers for the accounts API tests (no tests live here).

Import ``clear_state`` into a test module to get the autouse cache reset:
``from .test_api_helpers import clear_state  # noqa: F401``
"""

import time

import pyotp
import pytest
from django.core.cache import cache

from apps.accounts.models import MfaFactor, MfaType, User

PASSWORD = "Corr3ct-Horse-Battery-Staple"  # gitleaks:allow
NEW_PASSWORD = "An0ther-Long-Passphrase-42"  # gitleaks:allow
API = "/api/v1/auth/"


@pytest.fixture(autouse=True)
def clear_state():
    cache.clear()
    yield
    cache.clear()


def make_user(email="alice@example.org", password=PASSWORD, **extra) -> User:
    return User.objects.create_user(email=email, password=password, full_name="Alice Example", **extra)


def add_totp(user: User) -> str:
    secret = pyotp.random_base32()
    MfaFactor.objects.create(user=user, type=MfaType.TOTP, secret=secret)
    user.mfa_enabled = True
    user.save(update_fields=["mfa_enabled"])
    return secret


def totp_code(secret: str, offset: int = 0) -> str:
    return pyotp.TOTP(secret).at(time.time() + 30 * offset)


def login(client, email="alice@example.org", password=PASSWORD, **extra):
    return client.post(API + "login/", {"email": email, "password": password, **extra}, format="json")
