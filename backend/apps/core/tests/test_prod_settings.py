"""Production settings must fail closed on missing security configuration (Turnstile CAPTCHA)."""

import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from apps.core.checks import log_security_opt_outs, turnstile_configuration

BACKEND_DIR = Path(__file__).resolve().parents[3]
_CLEARED = ("TURNSTILE_SECRET_KEY", "TURNSTILE_SECRET_KEY_FILE", "TURNSTILE_DISABLED",
            "TURNSTILE_EXPECTED_HOSTNAMES", "TURNSTILE_ALLOW_TEST_CONFIG", "VAULT_ADDR", "TRUSTED_PROXY_IPS")
_HOSTNAMES = {"TURNSTILE_EXPECTED_HOSTNAMES": "lms.example.org"}
_TEST_SECRETS = ["1x0000000000000000000000000000000AA", "2x0000000000000000000000000000000AA",
                 "3x0000000000000000000000000000000AA"]


def _import_prod(tmp_path, **overrides) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in _CLEARED and not k.startswith("DJANGO_")}
    env.update({
        "DOCKER_SECRETS_DIR": str(tmp_path),  # empty: no real secrets picked up
        "DJANGO_SECRET_KEY": "x" * 64,
        "DB_HOST": "postgres",
        "REDIS_HOST": "redis",
        "FIELD_ENCRYPTION_KEYS": "k1:dGVzdC1rZXktMzItYnl0ZXMtZm9yLXRlc3RzLW9ubHk=",
        "DJANGO_ALLOWED_HOSTS": "lms.example.org",
        "DJANGO_CSRF_TRUSTED_ORIGINS": "https://lms.example.org",
        "TRUSTED_PROXY_IPS": "172.31.251.4",
        **overrides,
    })
    env = {k: v for k, v in env.items() if v is not None}
    code = "import config.settings.prod as p; print('ENABLED' if p.TURNSTILE_ENABLED else 'DISABLED')"
    return subprocess.run([sys.executable, "-c", code], cwd=BACKEND_DIR, env=env,
                          capture_output=True, text=True, timeout=60)


def test_prod_refuses_to_start_without_turnstile_secret(tmp_path):
    result = _import_prod(tmp_path)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "TURNSTILE_SECRET_KEY" in result.stderr


@pytest.mark.parametrize("value", [None, "", " , "])
def test_prod_refuses_to_start_without_trusted_proxy_ips(tmp_path, value):
    result = _import_prod(tmp_path, TURNSTILE_SECRET_KEY="0x-test-secret", TRUSTED_PROXY_IPS=value, **_HOSTNAMES)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "TRUSTED_PROXY_IPS" in result.stderr


def test_prod_starts_with_secret_from_env(tmp_path):
    result = _import_prod(tmp_path, TURNSTILE_SECRET_KEY="0x-test-secret", **_HOSTNAMES)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ENABLED"


def test_prod_refuses_to_start_without_expected_hostnames(tmp_path):
    result = _import_prod(tmp_path, TURNSTILE_SECRET_KEY="0x-test-secret")
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "TURNSTILE_EXPECTED_HOSTNAMES" in result.stderr


@pytest.mark.parametrize("secret", _TEST_SECRETS)
def test_prod_refuses_cloudflare_test_secrets(tmp_path, secret):
    result = _import_prod(tmp_path, TURNSTILE_SECRET_KEY=secret, **_HOSTNAMES)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "test secret" in result.stderr
    assert secret not in result.stderr.replace(f'TURNSTILE_SECRET_KEY="{secret}"', "")


@pytest.mark.parametrize("hostnames", [
    "example.com", "lms.example.org,example.com", "EXAMPLE.COM", "lms.example.org:8443", "localhost:8443",
    "https://lms.example.org", "lms.example.org/", "*.example.org", "lms.example.org.", "-lms.example.org",
])
def test_prod_refuses_test_or_non_bare_hostnames(tmp_path, hostnames):
    result = _import_prod(tmp_path, TURNSTILE_SECRET_KEY="0x-real-secret", TURNSTILE_EXPECTED_HOSTNAMES=hostnames)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "bare hostnames" in result.stderr


def test_explicit_false_flag_does_not_allow_test_configuration(tmp_path):
    result = _import_prod(tmp_path, TURNSTILE_SECRET_KEY=_TEST_SECRETS[0], TURNSTILE_ALLOW_TEST_CONFIG="false",
                          TURNSTILE_EXPECTED_HOSTNAMES="example.com")
    assert result.returncode != 0


@pytest.mark.parametrize("hostnames", ["example.com", "localhost:8443", "example.com,localhost:8443"])
def test_local_only_flag_allows_test_configuration(tmp_path, hostnames):
    result = _import_prod(tmp_path, TURNSTILE_SECRET_KEY=_TEST_SECRETS[0], TURNSTILE_ALLOW_TEST_CONFIG="true",
                          TURNSTILE_EXPECTED_HOSTNAMES=hostnames)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ENABLED"


def test_prod_starts_with_secret_from_docker_secret_file(tmp_path):
    (tmp_path / "turnstile_secret_key").write_text("0x-file-secret\n", encoding="utf-8")
    result = _import_prod(tmp_path, **_HOSTNAMES)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ENABLED"


def test_explicit_opt_out_is_allowed_and_reported_disabled(tmp_path):
    result = _import_prod(tmp_path, TURNSTILE_DISABLED="true")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "DISABLED"


def test_opt_out_wins_even_if_secret_present(tmp_path):
    result = _import_prod(tmp_path, TURNSTILE_DISABLED="true", TURNSTILE_SECRET_KEY="0x-test-secret")
    assert result.stdout.strip() == "DISABLED"


@pytest.mark.parametrize("disabled, secret, hostnames, expected_ids", [
    (False, None, ["lms.example.org"], ["securelearn.E001"]),
    (True, None, [], ["securelearn.W001"]),
    (False, "0x-secret", ["lms.example.org"], []),
    (False, "0x-secret", [], ["securelearn.E002"]),
    (False, "0x-secret", ["example.com"], ["securelearn.W002"]),  # hostname of Cloudflare's test secret
])
def test_deploy_check(settings, disabled, secret, hostnames, expected_ids):
    settings.TURNSTILE_DISABLED = disabled
    settings.TURNSTILE_SECRET_KEY = secret
    settings.TURNSTILE_EXPECTED_HOSTNAMES = hostnames
    assert [m.id for m in turnstile_configuration(None)] == expected_ids


def test_opt_out_logged_loudly_outside_debug(settings, caplog):
    settings.TURNSTILE_DISABLED = True
    settings.DEBUG = False
    with caplog.at_level(logging.WARNING, logger="securelearn.security"):
        log_security_opt_outs(logging.getLogger("securelearn.security"))
    assert any(getattr(r, "event", None) == "config.turnstile_disabled" for r in caplog.records)


def test_local_only_test_configuration_is_logged_at_startup(settings, caplog):
    settings.TURNSTILE_ALLOW_TEST_CONFIG = True
    settings.DEBUG = False
    with caplog.at_level(logging.WARNING, logger="securelearn.security"):
        log_security_opt_outs(logging.getLogger("securelearn.security"))
    assert any(getattr(r, "event", None) == "config.turnstile_test_config" for r in caplog.records)
