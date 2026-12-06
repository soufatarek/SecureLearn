"""Demo / load-test / DAST settings (D39, D41).

``from .prod import *`` first, so every production check (secrets, Ed25519 keys, the 900 s access-token TTL cap,
Turnstile, WebAuthn) runs unchanged. Then the demo tooling flag is switched on, and the module refuses to load
unless the public origin is local: it must never be used on a real deployment.

Demo-only overrides come from DEMO_* environment names that prod.py never reads, so production cannot pick
them up by accident.
"""

import os

from django.core.exceptions import ImproperlyConfigured

from apps.core.demo_guard import local_config_problem

from .prod import *  # noqa: F401,F403
from .prod import ALLOWED_HOSTS, CSRF_TRUSTED_ORIGINS, FRONTEND_ORIGIN, JWT_ACCESS_TTL_SECONDS, REST_FRAMEWORK

# Same rule the demo commands apply (apps/core/demo_guard.py): the origin, every allowed host and every trusted CSRF
# origin must be local, parsed with urlsplit.
_problem = local_config_problem(FRONTEND_ORIGIN, ALLOWED_HOSTS, CSRF_TRUSTED_ORIGINS)
if _problem:
    raise ImproperlyConfigured(f"config.settings.demo refuses to load: {_problem}")

DEMO_TOOLS_ENABLED = True

_ttl = os.environ.get("DEMO_JWT_ACCESS_TTL_SECONDS", "").strip()
if _ttl:
    try:
        JWT_ACCESS_TTL_SECONDS = int(_ttl)
    except ValueError:
        raise ImproperlyConfigured("DEMO_JWT_ACCESS_TTL_SECONDS must be an integer") from None
    if not 60 <= JWT_ACCESS_TTL_SECONDS <= 3600:
        raise ImproperlyConfigured("DEMO_JWT_ACCESS_TTL_SECONDS must be between 60 and 3600")

# Copy, never mutate prod's dicts. Used by the load test: all virtual users share one source address.
REST_FRAMEWORK = {**REST_FRAMEWORK, "DEFAULT_THROTTLE_RATES": dict(REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"])}
for _env, _scope in (("DEMO_THROTTLE_ANON", "anon"), ("DEMO_THROTTLE_USER", "user")):
    _rate = os.environ.get(_env, "").strip()
    if _rate:
        REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"][_scope] = _rate
