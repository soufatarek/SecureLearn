"""Pre-authenticated sessions for the k6 load test (M09-03, WP5). Demo-gated.

For each load-test student this creates a Django cache session (the same keys ``start_session`` and the login
view write), a sessions-registry row bound to the given User-Agent and client address (so device binding sees
no drift), and a generation-0 refresh token. No access token is issued: the k6 script refreshes first.

Only users of the load-test domain are touched (never the demo staff or students). Prints a JSON array ``[{"session": ..., "refresh": ...}]`` to stdout and NOTHING else there. Those are live
credentials for synthetic accounts: redirect the output to ``loadtest/out/sessions.json`` (git-ignored) and
delete it afterwards.
"""

import datetime
import json
import secrets
import uuid

from django.conf import settings
from django.contrib.sessions.backends.cache import SessionStore
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from apps.accounts.models import RefreshToken, User, UserSession
from apps.accounts.services import device
from apps.accounts.services.sessions import (
    SESSION_AUTH_AT_KEY,
    SESSION_ROW_KEY,
    hash_refresh_token,
    hash_session_key,
)
from apps.core.demo_guard import require_demo_tools
from apps.audit.services import record
from apps.core.management.commands.seed_loadtest import DOMAIN, MAX_STUDENTS


class Command(BaseCommand):
    help = "Mint sessions for the load-test students (demo-gated); JSON on stdout."

    def add_arguments(self, parser):
        parser.add_argument("--count", type=int, default=500)
        parser.add_argument("--ip", required=True, help="Client address the k6 container will have")
        parser.add_argument("--user-agent", required=True)

    def handle(self, *args, **opts):
        require_demo_tools()
        if not 1 <= opts["count"] <= MAX_STUDENTS:
            raise CommandError(f"--count must be between 1 and {MAX_STUDENTS}")
        users = list(User.objects.filter(email__endswith="@" + DOMAIN).order_by("email")[: opts["count"]])
        if len(users) < opts["count"]:
            raise CommandError(f"Only {len(users)} load-test students exist: run seed_loadtest --students first.")
        ua, ip = opts["user_agent"], opts["ip"]
        now = timezone.now()
        out = []
        for user in users:
            store = SessionStore()
            row_id = uuid.uuid4()
            store["_auth_user_id"] = str(user.pk)
            store["_auth_user_backend"] = "django.contrib.auth.backends.ModelBackend"
            store["_auth_user_hash"] = user.get_session_auth_hash()
            store[SESSION_ROW_KEY] = str(row_id)
            store[SESSION_AUTH_AT_KEY] = now.timestamp()
            store.create()
            row = UserSession.objects.create(
                id=row_id, user=user, session_key_hash=hash_session_key(store.session_key),
                device_hash=device.device_hash_for(ua, ip), ua_family=device.ua_family(ua), ip=ip,
                expires_at=now + datetime.timedelta(seconds=settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS))
            refresh_raw = secrets.token_urlsafe(32)
            RefreshToken.objects.create(session=row, token_hash=hash_refresh_token(refresh_raw), generation=0,
                                        access_jti=uuid.uuid4().hex, access_expires_at=now)
            out.append({"session": store.session_key, "refresh": refresh_raw})
        # One summary row, never one per session; ids and counts only, no session keys or tokens.
        record("loadtest.sessions.mint", actor=None, actor_role="SERVICE:loadtest", object_type="loadtest",
               object_id=str(len(out)))
        self.stdout.write(json.dumps(out))
