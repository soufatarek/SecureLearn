"""Password policy checks and single-use reset tokens.

Only the SHA-256 of a reset token is stored (``password_resets.token_hash``); the raw token
exists in the emailed link fragment only and is never logged.
"""

from __future__ import annotations

import datetime
import hashlib
import secrets

from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from apps.accounts.models import PasswordReset, User, UserStatus

RESET_MIN_INTERVAL_SECONDS = 60  # no more than one reset mail per account per minute
MAX_TOKEN_LENGTH = 128


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def check_new_password(password: str, user: User | None = None, field: str = "new_password") -> None:
    """Runs AUTH_PASSWORD_VALIDATORS (length, common, numeric, similarity, HIBP k-anonymity).

    HIBP fails open (logged as ``hibp.unavailable`` inside the validator, decision D17).
    """
    try:
        validate_password(password, user=user)
    except DjangoValidationError as exc:
        raise ValidationError({field: list(exc.messages)}) from None


def set_user_password(user: User, raw_password: str) -> None:
    """Stores an Argon2id hash and clears the lockout counters."""
    user.set_password(raw_password)
    user.failed_logins = 0
    user.locked_until = None
    user.save(update_fields=["password", "failed_logins", "locked_until", "updated_at"])


def issue_reset_token(user: User) -> str | None:
    """Invalidates unused tokens and returns a fresh raw token (None if rate limited)."""
    now = timezone.now()
    with transaction.atomic():
        recent = PasswordReset.objects.filter(
            user=user, created_at__gt=now - datetime.timedelta(seconds=RESET_MIN_INTERVAL_SECONDS)
        ).exists()
        if recent:
            return None
        PasswordReset.objects.filter(user=user, used_at__isnull=True).update(used_at=now)
        token = secrets.token_urlsafe(32)
        PasswordReset.objects.create(
            user=user,
            token_hash=hash_token(token),
            expires_at=now + datetime.timedelta(seconds=settings.PASSWORD_RESET_TTL_SECONDS),
        )
    return token


def consume_reset_token(token: str, new_password: str) -> User:
    """Validates the token and password, sets the password and burns the token, atomically.

    Raises a field error for an unknown, expired, used or foreign-status token (one message
    for all cases, so the response reveals nothing). A weak password does NOT burn the token.
    """
    invalid = ValidationError({"token": ["This reset link is invalid or has expired."]})
    if not token or len(token) > MAX_TOKEN_LENGTH:
        raise invalid
    now = timezone.now()
    with transaction.atomic():
        reset = (
            PasswordReset.objects.select_for_update()
            .select_related("user")
            .filter(token_hash=hash_token(token), used_at__isnull=True, expires_at__gt=now)
            .first()
        )
        if reset is None or reset.user.status != UserStatus.ACTIVE:
            raise invalid
        user = reset.user
        check_new_password(new_password, user)
        set_user_password(user, new_password)
        PasswordReset.objects.filter(user=user, used_at__isnull=True).update(used_at=now)
    return user
