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
            "TURNSTILE_EXPECTED_HOSTNAMES", "TURNSTILE_ALLOW_TEST_CONFIG", "VAULT_ADDR", "TRUSTED_PROXY_IPS",
            "WEBAUTHN_RP_ID", "FRONTEND_ORIGIN", "ALLOW_LOCALHOST_ORIGIN", "SUBMISSION_UPLOAD_ROOT",
            "CLAMAV_HOST", "REDIS_TLS", "REDIS_TLS_CA_FILE", "REDIS_PORT", "DB_SSLMODE", "DB_SSLROOTCERT")
_HOSTNAMES = {"TURNSTILE_EXPECTED_HOSTNAMES": "lms.example.org"}
def _ed25519_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")


_JWT_KEY = _ed25519_pem()
_TRANSCRIPT_KEY = _ed25519_pem()
_TEST_SECRETS = ["1x0000000000000000000000000000000AA", "2x0000000000000000000000000000000AA",
                 "3x0000000000000000000000000000000AA"]


def _import_prod(tmp_path, code=None, **overrides) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in _CLEARED and not k.startswith("DJANGO_")}
    ca_file = tmp_path / "internal-ca.pem"  # dummy PEM: prod only checks that the file exists
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nZHVtbXk=\n-----END CERTIFICATE-----\n")
    env.update({
        "DOCKER_SECRETS_DIR": str(tmp_path),  # empty: no real secrets picked up
        "DJANGO_SECRET_KEY": "x" * 64,
        "DB_HOST": "postgres",
        "REDIS_HOST": "redis",
        "FIELD_ENCRYPTION_KEYS": "k1:dGVzdC1rZXktMzItYnl0ZXMtZm9yLXRlc3RzLW9ubHk=",
        "DJANGO_ALLOWED_HOSTS": "lms.example.org",
        "DJANGO_CSRF_TRUSTED_ORIGINS": "https://lms.example.org",
        "TRUSTED_PROXY_IPS": "172.31.251.4",
        "WEBAUTHN_RP_ID": "lms.example.org",
        "FRONTEND_ORIGIN": "https://lms.example.org",
        "JWT_SIGNING_KEY": _JWT_KEY,
        "TRANSCRIPT_SIGNING_KEY": _TRANSCRIPT_KEY,
        "SUBMISSION_UPLOAD_ROOT": str(tmp_path / "uploads"),
        "CLAMAV_HOST": "clamav",
        "REDIS_TLS": "true",
        "REDIS_TLS_CA_FILE": str(ca_file),
        "DB_SSLMODE": "verify-full",
        "DB_SSLROOTCERT": str(ca_file),
        **overrides,
    })
    env = {k: v for k, v in env.items() if v is not None}
    code = code or "import config.settings.prod as p; print('ENABLED' if p.TURNSTILE_ENABLED else 'DISABLED')"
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


_WA = {"TURNSTILE_SECRET_KEY": "0x-test-secret", **_HOSTNAMES}


@pytest.mark.parametrize("missing", ["WEBAUTHN_RP_ID", "FRONTEND_ORIGIN"])
def test_prod_refuses_to_start_without_explicit_webauthn_config(tmp_path, missing):
    result = _import_prod(tmp_path, **{missing: None}, **_WA)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and missing in result.stderr


@pytest.mark.parametrize("rp_id, origin", [
    ("localhost", "https://localhost:8443"),
    ("localhost", "https://app.localhost"),
    ("127.0.0.1", "https://127.0.0.1:8443"),
    ("::1", "https://[::1]:8443"),
])
def test_prod_refuses_localhost_webauthn_without_flag(tmp_path, rp_id, origin):
    result = _import_prod(tmp_path, WEBAUTHN_RP_ID=rp_id, FRONTEND_ORIGIN=origin, **_WA)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr


def test_local_only_flag_allows_localhost_webauthn(tmp_path):
    result = _import_prod(tmp_path, WEBAUTHN_RP_ID="localhost", FRONTEND_ORIGIN="https://localhost:8443",
                          ALLOW_LOCALHOST_ORIGIN="true", **_WA)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("origin", [
    "http://securelearn.online", "https://securelearn.online/path", "https://securelearn.online?x=1",
    "securelearn.online", "https://securelearn.online:443", "HTTPS://SecureLearn.Online", "https://securelearn.online#",
    "https://securelearn.online?", " https://securelearn.online", "https://securelearn.online ",
    "https://securelearn.online:", "https://securelearn.online.", "https://localhost.", "https://127.0.0.2",
    "https://127.1", "https://0.0.0.0", "https://[::ffff:127.0.0.1]", "https://u@securelearn.online"])
def test_prod_refuses_non_https_or_non_origin_frontend(tmp_path, origin):
    result = _import_prod(tmp_path, WEBAUTHN_RP_ID="securelearn.online", FRONTEND_ORIGIN=origin, **_WA)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "FRONTEND_ORIGIN" in result.stderr


@pytest.mark.parametrize("rp_id", ["online", "securelearn.online.", "127.0.0.1", "Securelearn.Online", "other.example", "evilsecurelearn.online", "app.securelearn.online"])
def test_prod_refuses_rp_id_not_matching_origin_host(tmp_path, rp_id):
    result = _import_prod(tmp_path, WEBAUTHN_RP_ID=rp_id, FRONTEND_ORIGIN="https://securelearn.online", **_WA)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "WEBAUTHN_RP_ID" in result.stderr


@pytest.mark.parametrize("rp_id, origin", [
    ("securelearn.online", "https://securelearn.online"),
    ("securelearn.online", "https://securelearn.online/"),
    ("securelearn.online", "https://lms.securelearn.online:8443"),
])
def test_prod_accepts_valid_webauthn_pair(tmp_path, rp_id, origin):
    result = _import_prod(tmp_path, WEBAUTHN_RP_ID=rp_id, FRONTEND_ORIGIN=origin, **_WA)
    assert result.returncode == 0, result.stderr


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


def test_valid_origin_is_canonicalised(tmp_path):
    result = _import_prod(tmp_path, code="import config.settings.prod as p; print(p.FRONTEND_ORIGIN)",
                          WEBAUTHN_RP_ID="securelearn.online", FRONTEND_ORIGIN="https://securelearn.online/", **_WA)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "https://securelearn.online"


@pytest.mark.parametrize("rp_id, origin", [("127.0.0.1", "https://127.0.0.1"), ("::1", "https://[::1]")])
def test_ip_literals_refused_even_with_local_flag(tmp_path, rp_id, origin):
    result = _import_prod(tmp_path, WEBAUTHN_RP_ID=rp_id, FRONTEND_ORIGIN=origin, ALLOW_LOCALHOST_ORIGIN="true", **_WA)
    assert result.returncode != 0


def _rsa_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")


_BASE = {"TURNSTILE_SECRET_KEY": "0x-test-secret", **_HOSTNAMES}


def test_prod_requires_jwt_signing_key(tmp_path):
    result = _import_prod(tmp_path, JWT_SIGNING_KEY=None, **_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "JWT_SIGNING_KEY" in result.stderr


def test_prod_rejects_non_ed25519_signing_key(tmp_path):
    result = _import_prod(tmp_path, JWT_SIGNING_KEY=_rsa_pem(), **_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "Ed25519" in result.stderr


def test_prod_rejects_garbage_signing_key_without_echoing_it(tmp_path):
    result = _import_prod(tmp_path, JWT_SIGNING_KEY="not-a-pem-SECRETMARKER", **_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "SECRETMARKER" not in result.stderr


@pytest.mark.parametrize("ttl", ["1200", "30"])
def test_prod_rejects_access_ttl_outside_60_to_900(tmp_path, ttl):
    result = _import_prod(tmp_path, JWT_ACCESS_TTL_SECONDS=ttl, **_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "JWT_ACCESS_TTL_SECONDS" in result.stderr


def test_prod_keeps_the_host_prefixed_refresh_cookie(tmp_path):
    result = _import_prod(tmp_path, "import config.settings.prod as p; print(p.REFRESH_COOKIE_NAME, p.REFRESH_COOKIE_SECURE)",
                          **_BASE)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "__Host-refresh_token True"


def _pub_pem(key) -> str:
    from cryptography.hazmat.primitives import serialization

    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def test_prod_accepts_valid_previous_public_keys(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    bundle = _pub_pem(Ed25519PrivateKey.generate()) + _pub_pem(Ed25519PrivateKey.generate())
    result = _import_prod(tmp_path, JWT_PREVIOUS_PUBLIC_KEYS=bundle, **_BASE)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("kind", ["rsa", "garbage", "private", "trailing"])
def test_prod_rejects_bad_previous_public_keys(tmp_path, kind):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    good = _pub_pem(Ed25519PrivateKey.generate())
    bundle = {
        "rsa": _pub_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        "garbage": "-----BEGIN PUBLIC KEY-----\nnot base64!\n-----END PUBLIC KEY-----\n",
        "private": _ed25519_pem(),
        "trailing": good + "stray text",
    }[kind]
    result = _import_prod(tmp_path, JWT_PREVIOUS_PUBLIC_KEYS=bundle, **_BASE)
    assert result.returncode != 0 and "JWT_PREVIOUS_PUBLIC_KEYS" in result.stderr


# --- coursework uploads (WP2, D34) ---------------------------------------------------
def test_prod_refuses_relative_upload_root(tmp_path):
    result = _import_prod(tmp_path, SUBMISSION_UPLOAD_ROOT="var/uploads", TURNSTILE_SECRET_KEY="0x-real-secret", **_HOSTNAMES)
    assert result.returncode != 0
    assert "SUBMISSION_UPLOAD_ROOT" in result.stderr


def test_prod_refuses_missing_clamav_host(tmp_path):
    result = _import_prod(tmp_path, CLAMAV_HOST="", TURNSTILE_SECRET_KEY="0x-real-secret", **_HOSTNAMES)
    assert result.returncode != 0
    assert "CLAMAV_HOST" in result.stderr


def test_prod_refuses_a_fake_scanner(tmp_path):
    # AV_SCANNER is not environment-driven, so the guard is proven by patching the base module first.
    code = ("import config.settings.base as b; b.AV_SCANNER = 'apps.assessment.tests.conftest.FakeScanner'\n"
            "import config.settings.prod")
    result = _import_prod(tmp_path, code=code, TURNSTILE_SECRET_KEY="0x-real-secret", **_HOSTNAMES)
    assert result.returncode != 0
    assert "AV_SCANNER" in result.stderr


def test_prod_starts_with_absolute_upload_root_and_clamav(tmp_path):
    result = _import_prod(tmp_path, TURNSTILE_SECRET_KEY="0x-real-secret", **_HOSTNAMES)
    assert result.returncode == 0, result.stderr


# --- transcript signing key (D36) ------------------------------------------------------------------------------
def test_prod_requires_transcript_signing_key(tmp_path):
    result = _import_prod(tmp_path, TRANSCRIPT_SIGNING_KEY=None, **_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "TRANSCRIPT_SIGNING_KEY" in result.stderr


def test_prod_refuses_a_transcript_key_equal_to_the_jwt_key(tmp_path):
    result = _import_prod(tmp_path, TRANSCRIPT_SIGNING_KEY=_JWT_KEY, **_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "must differ from JWT_SIGNING_KEY" in result.stderr


def test_prod_rejects_non_ed25519_transcript_key(tmp_path):
    result = _import_prod(tmp_path, TRANSCRIPT_SIGNING_KEY=_rsa_pem(), **_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "TRANSCRIPT_SIGNING_KEY" in result.stderr


def test_prod_rejects_garbage_transcript_key_without_echoing_it(tmp_path):
    result = _import_prod(tmp_path, TRANSCRIPT_SIGNING_KEY="not-a-pem-SECRETMARKER", **_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "SECRETMARKER" not in result.stderr


def test_prod_starts_with_a_distinct_transcript_key(tmp_path):
    result = _import_prod(tmp_path, "import config.settings.prod as p; print(bool(p.TRANSCRIPT_SIGNING_KEY))", **_BASE)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "True"


def test_worker_and_migrate_may_run_without_the_transcript_key_but_never_with_the_jwt_key(tmp_path):
    ok = _import_prod(tmp_path, TRANSCRIPT_SIGNING_KEY=None, REQUIRE_TRANSCRIPT_SIGNING_KEY="false", **_BASE)
    assert ok.returncode == 0, ok.stderr
    bad = _import_prod(tmp_path, TRANSCRIPT_SIGNING_KEY=_JWT_KEY, REQUIRE_TRANSCRIPT_SIGNING_KEY="false", **_BASE)
    assert bad.returncode != 0 and "must differ" in bad.stderr


def _pub(key_pem: str) -> str:
    from cryptography.hazmat.primitives import serialization

    return serialization.load_pem_private_key(key_pem.encode(), password=None).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def test_prod_accepts_valid_previous_transcript_public_keys(tmp_path):
    result = _import_prod(tmp_path, "import config.settings.prod as p; print('ok')",
                          TRANSCRIPT_PREVIOUS_PUBLIC_KEYS=_pub(_ed25519_pem()), **_BASE)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("kind", ["garbage", "private", "rsa", "jwt", "current"])
def test_prod_rejects_bad_previous_transcript_public_keys(tmp_path, kind):
    bundle = {"garbage": "not a key", "private": _ed25519_pem(), "rsa": _rsa_pem(),
              "jwt": _pub(_JWT_KEY), "current": _pub(_TRANSCRIPT_KEY)}[kind]
    if kind == "rsa":
        from cryptography.hazmat.primitives import serialization

        bundle = serialization.load_pem_private_key(bundle.encode(), password=None).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    result = _import_prod(tmp_path, TRANSCRIPT_PREVIOUS_PUBLIC_KEYS=bundle, **_BASE)
    assert result.returncode != 0
    assert "TRANSCRIPT_PREVIOUS_PUBLIC_KEYS" in result.stderr


# --------------------------------------------------------------------------- internal transport (WP7a, D42)
_TLS_BASE = dict(TURNSTILE_SECRET_KEY="0x-test-secret", **_HOSTNAMES)


@pytest.mark.parametrize("value", [None, "", "false"])
def test_prod_refuses_redis_without_tls(tmp_path, value):
    result = _import_prod(tmp_path, REDIS_TLS=value, **_TLS_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "REDIS_TLS must be true" in result.stderr


def test_prod_refuses_a_missing_redis_ca_file(tmp_path):
    result = _import_prod(tmp_path, REDIS_TLS_CA_FILE=str(tmp_path / "nope.pem"), **_TLS_BASE)
    assert result.returncode != 0 and "REDIS_TLS_CA_FILE must name the internal CA file" in result.stderr
    result = _import_prod(tmp_path, REDIS_TLS_CA_FILE="", **_TLS_BASE)
    assert result.returncode != 0 and "REDIS_TLS_CA_FILE" in result.stderr


@pytest.mark.parametrize("mode", ["prefer", "require", "verify-ca", "disable"])
def test_prod_refuses_a_weaker_database_sslmode(tmp_path, mode):
    result = _import_prod(tmp_path, DB_SSLMODE=mode, **_TLS_BASE)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "DB_SSLMODE must be verify-full" in result.stderr


def test_prod_refuses_verify_full_without_a_root_cert(tmp_path):
    result = _import_prod(tmp_path, DB_SSLROOTCERT=None, **_TLS_BASE)
    assert result.returncode != 0 and "DB_SSLMODE must be verify-full" in result.stderr


def test_prod_redis_tls_cache_and_broker_settings(tmp_path):
    code = ("import ssl, config.settings.prod as p; o = p.CACHES['default']['OPTIONS']; "
            "print(p.CACHES['default']['LOCATION'].startswith('rediss://'), o['ssl_cert_reqs'], "
            "o['ssl_check_hostname'] is True, o['ssl_min_version'] == ssl.TLSVersion.TLSv1_3, "
            "p.CELERY_BROKER_URL.startswith('rediss://'), "
            "p.CELERY_BROKER_USE_SSL['ssl_cert_reqs'] == ssl.CERT_REQUIRED, "
            "p.CELERY_BROKER_USE_SSL['ssl_ca_certs'] == o['ssl_ca_certs'])")
    result = _import_prod(tmp_path, code=code, **_TLS_BASE)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["True", "required", "True", "True", "True", "True", "True"]
