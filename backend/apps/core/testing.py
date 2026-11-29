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
    that have no row in the sessions table (that rejection is itself tested).
    """
    import datetime

    from django.conf import settings
    from django.utils import timezone

    from apps.accounts.models import UserSession
    from apps.accounts.services.sessions import SESSION_AUTH_AT_KEY, SESSION_ROW_KEY, hash_session_key

    client.force_login(user)
    session = client.session
    now = timezone.now()
    row = UserSession.objects.create(
        user=user,
        refresh_token_hash=hash_session_key(session.session_key),
        expires_at=now + datetime.timedelta(seconds=settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS),
    )
    session[SESSION_ROW_KEY] = str(row.id)
    session[SESSION_AUTH_AT_KEY] = now.timestamp()
    session.save()
    return row
