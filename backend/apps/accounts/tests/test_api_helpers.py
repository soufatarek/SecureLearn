"""Shared helpers for the accounts API tests (no tests live here).

Import ``clear_state`` into a test module to get the autouse cache reset:
``from .test_api_helpers import clear_state  # noqa: F401``
"""

import re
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


def adopt_token(client, res):
    """Do what the SPA does: keep the access token from a login response and send it as the bearer."""
    if res.status_code == 200 and isinstance(res.json(), dict) and "access_token" in res.json():
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {res.json()['access_token']}")
    return res


def login(client, email="alice@example.org", password=PASSWORD, **extra):
    res = client.post(API + "login/", {"email": email, "password": password, **extra}, format="json")
    return adopt_token(client, res)


def issue_enrolment_code(user: User) -> str:
    """A fresh D26 enrolment code for ``user``, bypassing the mail and its rate limits."""
    from apps.accounts.services import enrolment

    cache.delete_many([f"mfa_enrol_sent:{user.pk}", f"mfa_enrol_hour:{user.pk}"])
    return enrolment.issue_code(user)


def emailed_enrolment_code(index: int = -1) -> str:
    """The staff MFA enrolment code (D26) from a message in django.core.mail.outbox."""
    from django.core import mail

    enrolment_mails = [m for m in mail.outbox if m.subject == "Your SecureLearn multi-factor enrolment code"]
    match = re.search(r"\n\n([A-Za-z0-9_-]{20,})\n\n", enrolment_mails[index].body)
    assert match, "no enrolment code in the e-mail"
    return match.group(1)
