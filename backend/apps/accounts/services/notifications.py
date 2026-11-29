"""Security e-mails. Content never includes codes, secrets or session identifiers.

The only credential-bearing mail is the password-reset link (token in the URL fragment, so
it never reaches servers or access logs).
"""

from __future__ import annotations

import logging

from django.conf import settings
from django.core.mail import EmailMessage

logger = logging.getLogger("securelearn.security")

KINDS = {
    "new_device": (
        "New sign-in to your SecureLearn account",
        "We noticed a sign-in to your account from a device or network we have not seen "
        "recently. If this was you, no action is needed. If not, change your password and "
        "review your active sessions under Account > Security.",
    ),
    "password_changed": (
        "Your SecureLearn password was changed",
        "The password for your account was changed. If you did not do this, use the "
        "forgot-password page immediately and contact the service desk.",
    ),
    "mfa_changed": (
        "Your SecureLearn sign-in methods changed",
        "A multi-factor authentication method was added to or removed from your account. If "
        "you did not do this, change your password and contact the service desk.",
    ),
}


def send_security_notice(email: str, kind: str) -> None:
    if kind not in KINDS:
        raise ValueError("unknown notification kind")
    subject, body = KINDS[kind]
    EmailMessage(subject=subject, body=body, from_email=settings.DEFAULT_FROM_EMAIL, to=[email]).send()


def send_reset_link(email: str, token: str) -> None:
    link = f"{settings.FRONTEND_ORIGIN.rstrip('/')}/password/reset#token={token}"
    body = (
        "Use the link below to choose a new password. It works once and expires in "
        f"{settings.PASSWORD_RESET_TTL_SECONDS // 60} minutes.\n\n{link}\n\n"
        "If you did not ask for this, ignore this message; your password is unchanged."
    )
    EmailMessage(subject="Reset your SecureLearn password", body=body,
                 from_email=settings.DEFAULT_FROM_EMAIL, to=[email]).send()


def enqueue_security_email(user_id, kind: str) -> None:
    """Queue a notice without ever failing the request if the broker is down."""
    from apps.accounts.tasks import send_security_email

    try:
        send_security_email.delay(str(user_id), kind)
    except Exception:  # noqa: BLE001 - notification is best effort; never block auth flows
        logger.warning("security email could not be queued", extra={"event": "notify.queue_failed", "kind": kind})


def enqueue_reset_email(user_id) -> None:
    from apps.accounts.tasks import send_password_reset_email

    try:
        send_password_reset_email.delay(str(user_id))
    except Exception:  # noqa: BLE001
        logger.warning("reset email could not be queued", extra={"event": "notify.queue_failed", "kind": "reset"})
