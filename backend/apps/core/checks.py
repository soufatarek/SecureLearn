"""Deployment system checks for security-relevant configuration (shown by `manage.py check --deploy`)."""

from django.conf import settings
from django.core.checks import Error, Tags, Warning, register


@register(Tags.security, deploy=True)
def turnstile_configuration(app_configs, **kwargs):
    if getattr(settings, "TURNSTILE_DISABLED", False):
        return [Warning(
            "Login CAPTCHA (Cloudflare Turnstile) is explicitly DISABLED via TURNSTILE_DISABLED.",
            hint="Unset TURNSTILE_DISABLED and provide TURNSTILE_SECRET_KEY unless this is a deliberate, "
                 "documented exception.",
            id="securelearn.W001",
        )]
    if not getattr(settings, "TURNSTILE_SECRET_KEY", None):
        return [Error(
            "TURNSTILE_SECRET_KEY is missing, so the login CAPTCHA would be off.",
            hint="Provide the secret (Docker secret turnstile_secret_key / Vault) or opt out explicitly "
                 "with TURNSTILE_DISABLED=true.",
            id="securelearn.E001",
        )]
    hostnames = getattr(settings, "TURNSTILE_EXPECTED_HOSTNAMES", [])
    if not hostnames:
        return [Error(
            "TURNSTILE_EXPECTED_HOSTNAMES is empty, so every CAPTCHA token would be rejected.",
            hint="Set it to the public hostname(s) of the LMS.",
            id="securelearn.E002",
        )]
    if "example.com" in hostnames:
        return [Warning(
            "TURNSTILE_EXPECTED_HOSTNAMES contains example.com, the hostname of Cloudflare's always-pass "
            "test secret, so that secret would satisfy the login CAPTCHA.",
            hint="Local stack only. In production list the public hostname(s) of the LMS.",
            id="securelearn.W002",
        )]
    return []


def log_security_opt_outs(logger) -> None:
    """Called once per process from CoreConfig.ready(): make deliberate opt-outs visible in the SIEM."""
    if getattr(settings, "TURNSTILE_DISABLED", False) and not settings.DEBUG:
        logger.warning(
            "SECURITY OPT-OUT: login CAPTCHA (Turnstile) disabled by TURNSTILE_DISABLED",
            extra={"event": "config.turnstile_disabled"},
        )
    if getattr(settings, "TURNSTILE_ALLOW_TEST_CONFIG", False) and not settings.DEBUG:
        logger.warning(
            "LOCAL-ONLY MODE: Cloudflare Turnstile test configuration is allowed by TURNSTILE_ALLOW_TEST_CONFIG",
            extra={"event": "config.turnstile_test_config"},
        )
