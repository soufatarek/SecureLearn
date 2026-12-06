"""Test-only helpers. Never referenced by non-test settings."""

from django.contrib.auth.hashers import Argon2PasswordHasher


class FastArgon2PasswordHasher(Argon2PasswordHasher):
    """Still Argon2id, with tiny cost parameters so the test suite runs quickly."""

    time_cost = 1
    memory_cost = 1024
    parallelism = 1


def login(client, user):
    """Log ``client`` in exactly as apps.accounts.services.sessions.start_session would.

    Plain ``client.force_login`` is NOT enough: SessionPolicyMiddleware rejects sessions
    that have no row in the sessions table (that rejection is itself tested). The client also gets
    the access token as its default ``Authorization`` header and the refresh cookie (D32), computed
    with the test client's defaults: empty User-Agent, REMOTE_ADDR 127.0.0.1.
    """
    import datetime

    from django.conf import settings
    from django.test import RequestFactory
    from django.utils import timezone

    from apps.accounts.models import UserSession
    from apps.accounts.services import device
    from apps.accounts.services.sessions import (
        SESSION_AUTH_AT_KEY,
        SESSION_ROW_KEY,
        hash_session_key,
        issue_tokens,
    )

    client.force_login(user)
    session = client.session
    now = timezone.now()
    probe = RequestFactory().get("/", REMOTE_ADDR="127.0.0.1")
    probe.client_ip = "127.0.0.1"
    row = UserSession.objects.create(
        user=user,
        session_key_hash=hash_session_key(session.session_key),
        device_hash=device.device_hash(probe),
        ua_family=device.request_ua_family(probe),
        expires_at=now + datetime.timedelta(seconds=settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS),
    )
    session[SESSION_ROW_KEY] = str(row.id)
    session[SESSION_AUTH_AT_KEY] = now.timestamp()
    session.save()
    issued, refresh_raw = issue_tokens(row, generation=0)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {issued.token}")
    client.cookies[settings.REFRESH_COOKIE_NAME] = refresh_raw
    return row
