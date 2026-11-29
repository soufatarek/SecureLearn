"""Celery tasks for identity e-mail. Arguments are ids and kinds only: the reset task mints
its own token so no credential ever travels through the broker."""

from __future__ import annotations

from celery import shared_task

from apps.accounts.models import User, UserStatus
from apps.accounts.services import notifications, passwords
from apps.audit.services import record


@shared_task(name="accounts.send_security_email", autoretry_for=(OSError,), retry_backoff=True, max_retries=3)
def send_security_email(user_id: str, kind: str) -> None:
    user = User.objects.filter(pk=user_id, status=UserStatus.ACTIVE).first()
    if user is None:
        return
    notifications.send_security_notice(user.email, kind)


@shared_task(name="accounts.send_password_reset_email", autoretry_for=(OSError,), retry_backoff=True, max_retries=3)
def send_password_reset_email(user_id: str) -> None:
    user = User.objects.filter(pk=user_id, status=UserStatus.ACTIVE).first()
    if user is None:
        return
    token = passwords.issue_reset_token(user)
    if token is None:
        return  # rate limited: a mail went out in the last minute
    notifications.send_reset_link(user.email, token)
    record("auth.password_reset.issued", actor=user, object_type="user", object_id=user.pk)
