"""Gate for demo/test management commands and for config.settings.demo (D39).

The demo tools hold synthetic data and, with --totp, derive MFA secrets from a seed, so they must never run against a
real deployment. Three independent conditions must all hold:

1. ``settings.DEMO_TOOLS_ENABLED`` (True only in dev, test and demo settings);
2. every public host the process answers to is local: FRONTEND_ORIGIN, every ALLOWED_HOSTS entry and every
   CSRF_TRUSTED_ORIGINS host, parsed with urlsplit (so ``localhost.evil.com``, ``127.0.0.1.nip.io`` and
   ``localhost@evil.com`` are all refused);
3. the database holds no real user: every e-mail must end with ``.securelearn.invalid`` (no exceptions).
"""

from urllib.parse import urlsplit

from django.conf import settings
from django.core.management.base import CommandError

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "backend", "nginx"})
TEST_CLIENT_HOST = "testserver"  # appended to ALLOWED_HOSTS by Django's test runner
SYNTHETIC_SUFFIX = ".securelearn.invalid"


def origin_host(origin: str) -> str | None:
    try:
        return urlsplit(origin or "").hostname
    except ValueError:
        return None


def local_config_problem(frontend_origin: str, allowed_hosts, csrf_origins) -> str | None:
    """A message naming the first non-local setting, or None when everything is local."""
    if origin_host(frontend_origin) not in {"localhost", "127.0.0.1"}:
        return "FRONTEND_ORIGIN must be localhost or 127.0.0.1"
    for host in allowed_hosts or []:
        if str(host).lower() not in LOCAL_HOSTS | {TEST_CLIENT_HOST}:
            return "ALLOWED_HOSTS must contain only localhost, 127.0.0.1, backend and nginx"
    for origin in csrf_origins or []:
        if origin_host(str(origin)) not in LOCAL_HOSTS:
            return "CSRF_TRUSTED_ORIGINS must all be local origins"
    return None


def require_demo_tools() -> None:
    """Raise CommandError unless demo tooling is enabled, every host is local and no real user exists."""
    if not getattr(settings, "DEMO_TOOLS_ENABLED", False):
        raise CommandError("Demo tooling is disabled (settings.DEMO_TOOLS_ENABLED is False).")
    problem = local_config_problem(settings.FRONTEND_ORIGIN, settings.ALLOWED_HOSTS, settings.CSRF_TRUSTED_ORIGINS)
    if problem:
        raise CommandError(f"Demo tooling refuses to run: {problem}.")
    from apps.accounts.models import User

    if User.objects.exclude(email__iendswith=SYNTHETIC_SUFFIX).exists():
        raise CommandError(f"Demo tooling refuses to run: the database holds a user whose e-mail does not end "
                           f"with {SYNTHETIC_SUFFIX} (a real deployment).")
