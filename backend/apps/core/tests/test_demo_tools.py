"""WP5 (D39, D41): demo tooling gate, deterministic seed with TOTP pre-enrolment, load-test seeding."""

import io
import json

import pyotp
import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import override_settings

from apps.accounts.models import MfaFactor, RefreshToken, User, UserSession
from apps.audit.models import AuditLog
from apps.core.demo import STAFF_KEYS
from apps.core.management.commands.seed_demo import derive_totp_secret
from apps.core.tests.test_prod_settings import _import_prod

PASSWORD = "Correct-Horse-Battery-9"
SEED = "unit-test-seed-not-a-secret"
_LOCAL = {"WEBAUTHN_RP_ID": "localhost", "FRONTEND_ORIGIN": "https://localhost:8443",
          "ALLOW_LOCALHOST_ORIGIN": "true", "TURNSTILE_SECRET_KEY": "0x-test-secret",
          "TURNSTILE_EXPECTED_HOSTNAMES": "localhost", "DJANGO_ALLOWED_HOSTS": "localhost,127.0.0.1,backend",
          "DJANGO_CSRF_TRUSTED_ORIGINS": "https://localhost:8443"}
_DEMO = "import config.settings.demo as d; print(d.DEMO_TOOLS_ENABLED, d.JWT_ACCESS_TTL_SECONDS)"


@pytest.fixture
def seed_env(monkeypatch):
    monkeypatch.setenv("DEMO_PASSWORD", PASSWORD)
    monkeypatch.setenv("DEMO_TOTP_SEED", SEED)


def _seed(*extra) -> str:
    out = io.StringIO()
    call_command("seed_demo", "--allow-non-debug", *extra, stdout=out)
    return out.getvalue()


# --------------------------------------------------------------------------- the gate
@pytest.mark.django_db
def test_seed_demo_refuses_when_tools_disabled(seed_env):
    with override_settings(DEMO_TOOLS_ENABLED=False):
        with pytest.raises(CommandError, match="disabled"):
            _seed()
    assert not User.objects.exists()


@pytest.mark.django_db
def test_seed_demo_refuses_non_localhost_origin(seed_env):
    with override_settings(DEMO_TOOLS_ENABLED=True, FRONTEND_ORIGIN="https://lms.example.org"):
        with pytest.raises(CommandError, match="localhost"):
            _seed()
    assert not User.objects.exists()


@pytest.mark.django_db
def test_seed_demo_needs_the_totp_seed(monkeypatch):
    monkeypatch.setenv("DEMO_PASSWORD", PASSWORD)
    monkeypatch.delenv("DEMO_TOTP_SEED", raising=False)
    with pytest.raises(CommandError, match="DEMO_TOTP_SEED"):
        _seed("--totp")


@pytest.mark.django_db
def test_load_test_commands_are_gated():
    with override_settings(DEMO_TOOLS_ENABLED=False):
        for name, args in (("seed_loadtest", ["--students", "1"]),
                           ("mint_loadtest_sessions", ["--count", "1", "--ip", "172.31.250.10",
                                                       "--user-agent", "x"])):
            with pytest.raises(CommandError, match="disabled"):
                call_command(name, *args)


def test_prod_hard_codes_demo_tools_off_even_with_the_env_set(tmp_path):
    result = _import_prod(tmp_path, code="import config.settings.prod as p; print(p.DEMO_TOOLS_ENABLED)",
                          DEMO_TOOLS_ENABLED="true", **_LOCAL)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False"


# --------------------------------------------------------------------------- demo.py settings
def test_demo_settings_load_on_localhost_and_keep_the_prod_ttl_cap(tmp_path):
    result = _import_prod(tmp_path, code=_DEMO, **_LOCAL)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["True", "600"]  # the prod default, no DEMO_* override set


def test_demo_settings_still_apply_the_prod_ttl_cap(tmp_path):
    result = _import_prod(tmp_path, code=_DEMO, JWT_ACCESS_TTL_SECONDS="901", **_LOCAL)
    assert result.returncode != 0 and "JWT_ACCESS_TTL_SECONDS" in result.stderr


def test_demo_settings_refuse_a_non_localhost_origin(tmp_path):
    env = {**_LOCAL, "WEBAUTHN_RP_ID": "lms.example.org", "FRONTEND_ORIGIN": "https://lms.example.org",
           "ALLOW_LOCALHOST_ORIGIN": "false", "TURNSTILE_EXPECTED_HOSTNAMES": "lms.example.org"}
    result = _import_prod(tmp_path, code=_DEMO, **env)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and "localhost" in result.stderr


@pytest.mark.parametrize("name,value,fragment", [
    ("DJANGO_ALLOWED_HOSTS", "localhost,lms.example.org", "ALLOWED_HOSTS"),
    ("DJANGO_ALLOWED_HOSTS", "localhost.evil.com", "ALLOWED_HOSTS"),
    ("DJANGO_CSRF_TRUSTED_ORIGINS", "https://localhost:8443,https://lms.example.org", "CSRF_TRUSTED_ORIGINS"),
    ("DJANGO_CSRF_TRUSTED_ORIGINS", "https://localhost@evil.com", "CSRF_TRUSTED_ORIGINS"),
])
def test_demo_settings_refuse_public_hosts_even_with_a_local_origin(tmp_path, name, value, fragment):
    result = _import_prod(tmp_path, code=_DEMO, **{**_LOCAL, name: value})
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr and fragment in result.stderr


@pytest.mark.parametrize("origin", ["https://localhost.evil.com", "https://127.0.0.1.nip.io",
                                    "https://localhost@evil.com", "https://evil.com#localhost", "not a url"])
def test_guard_host_parsing_refuses_lookalike_origins(origin):
    from apps.core.demo_guard import local_config_problem

    assert local_config_problem(origin, ["localhost"], []) is not None
    assert local_config_problem("https://localhost:8443", ["localhost"], [origin]) is not None
    assert local_config_problem("https://localhost:8443", ["localhost.evil.com"], []) is not None
    assert local_config_problem("https://localhost:8443", ["localhost", "127.0.0.1", "backend", "nginx"],
                                ["https://nginx:8443", "https://127.0.0.1:8443"]) is None


@pytest.mark.django_db
def test_seed_demo_refuses_public_allowed_hosts(seed_env):
    with override_settings(ALLOWED_HOSTS=["localhost", "lms.example.org"]):
        with pytest.raises(CommandError, match="ALLOWED_HOSTS"):
            _seed()
    with override_settings(CSRF_TRUSTED_ORIGINS=["https://lms.example.org"]):
        with pytest.raises(CommandError, match="CSRF_TRUSTED_ORIGINS"):
            _seed()
    assert not User.objects.exists()


@pytest.mark.django_db
def test_demo_tools_refuse_when_a_real_user_exists(seed_env):
    User.objects.create_user(email="student@university.example", password=None, full_name="Real Person")
    for name, args in (("seed_demo", ["--allow-non-debug"]), ("seed_loadtest", ["--students", "1"]),
                       ("mint_loadtest_sessions", ["--count", "1", "--ip", "172.31.240.10", "--user-agent", "x"])):
        with pytest.raises(CommandError, match="real deployment"):
            call_command(name, *args)
    assert User.objects.count() == 1


def test_prod_ignores_the_demo_ttl_override(tmp_path):
    result = _import_prod(tmp_path, code="import config.settings.prod as p; print(p.JWT_ACCESS_TTL_SECONDS)",
                          DEMO_JWT_ACCESS_TTL_SECONDS="3600", TURNSTILE_SECRET_KEY="0x-test-secret",
                          TURNSTILE_EXPECTED_HOSTNAMES="lms.example.org")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "600"


@pytest.mark.parametrize("value,ok", [("3600", True), ("60", True), ("59", False), ("3601", False), ("abc", False)])
def test_demo_ttl_override_range(tmp_path, value, ok):
    result = _import_prod(tmp_path, code=_DEMO, DEMO_JWT_ACCESS_TTL_SECONDS=value, **_LOCAL)
    assert (result.returncode == 0) is ok, result.stderr
    if ok:
        assert result.stdout.split() == ["True", value]


def test_demo_throttle_overrides_replace_only_anon_and_user(tmp_path):
    code = ("import config.settings.demo as d, config.settings.prod as p;"
            "r=d.REST_FRAMEWORK['DEFAULT_THROTTLE_RATES'];q=p.REST_FRAMEWORK['DEFAULT_THROTTLE_RATES'];"
            "print(r['anon'], r['user'], r['auth'], q['anon'], q['user'])")
    result = _import_prod(tmp_path, code=code, DEMO_THROTTLE_ANON="2000/min", DEMO_THROTTLE_USER="1000/min", **_LOCAL)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["2000/min", "1000/min", "10/min", "30/min", "100/min"]


# --------------------------------------------------------------------------- seed behaviour
@pytest.mark.django_db
def test_seed_demo_is_idempotent(seed_env):
    _seed("--totp")
    users, factors, audits = User.objects.count(), MfaFactor.objects.count(), AuditLog.objects.count()
    assert factors == len(STAFF_KEYS)
    out = _seed("--totp")
    assert User.objects.count() == users and MfaFactor.objects.count() == factors
    assert "already has a second factor" in out
    assert AuditLog.objects.filter(action="mfa.totp.enrol").count() == len(STAFF_KEYS)
    assert AuditLog.objects.count() == audits  # nothing new on the second run


@pytest.mark.django_db
def test_seed_demo_adds_dast_and_idor_students(seed_env):
    _seed()
    assert User.objects.filter(email="dast_lockout@demo.securelearn.invalid").exists()
    third = User.objects.get(email="student_third@demo.securelearn.invalid")
    assert third.role_grants.filter(role__code="STUDENT").exists()
    assert not MfaFactor.objects.exists()  # no --totp: no factors


@pytest.mark.django_db
def test_seed_totp_secret_verifies_and_is_deterministic(seed_env):
    out = _seed("--totp")
    for key in STAFF_KEYS:
        user = User.objects.get(email=f"{key}@demo.securelearn.invalid")
        factor = user.mfa_factors.get()
        user.refresh_from_db()
        assert user.mfa_enabled and factor.type == "TOTP"
        assert factor.secret == derive_totp_secret(SEED, user.email)
        assert pyotp.TOTP(factor.secret).verify(pyotp.TOTP(factor.secret).now())
        assert f"{user.email}  {factor.secret}  otpauth://totp/" in out
        assert "issuer=SecureLearn-Demo" in out
    row = AuditLog.objects.filter(action="mfa.totp.enrol").first()
    assert row.actor_id is None and row.actor_role == "SERVICE:demo-seed"
    assert derive_totp_secret(SEED, "a@x.invalid") == derive_totp_secret(SEED, "a@x.invalid")
    assert derive_totp_secret(SEED, "a@x.invalid") != derive_totp_secret("other-seed", "a@x.invalid")


# --------------------------------------------------------------------------- load test
@pytest.mark.django_db
def test_seed_loadtest_and_mint_sessions(seed_env):
    from django.contrib.sessions.backends.cache import SessionStore

    from apps.accounts.services import device
    from apps.accounts.services.sessions import hash_session_key

    with pytest.raises(CommandError, match="seed_demo"):
        call_command("seed_loadtest", "--students", "2")
    _seed()
    call_command("seed_loadtest", "--students", "3", stdout=io.StringIO())
    call_command("seed_loadtest", "--students", "3", stdout=io.StringIO())  # idempotent
    students = User.objects.filter(email__endswith="@loadtest.securelearn.invalid")
    assert students.count() == 3
    assert all(not u.has_usable_password() and u.enrolments.count() == 2 for u in students)
    out = io.StringIO()
    call_command("mint_loadtest_sessions", "--count", "3", "--ip", "172.31.250.10",
                 "--user-agent", "SecureLearn-k6/1.0", stdout=out)
    minted = json.loads(out.getvalue())
    assert len(minted) == 3 and len({m["session"] for m in minted}) == 3
    ua, ip = "SecureLearn-k6/1.0", "172.31.250.10"
    for item in minted:
        row = UserSession.objects.get(session_key_hash=hash_session_key(item["session"]))
        assert row.device_hash == device.device_hash_for(ua, ip) and row.ip == ip
        token = RefreshToken.objects.get(session=row)
        assert token.generation == 0 and token.used_at is None
        session = SessionStore(item["session"])
        assert session["_sl_sid"] == str(row.id) and session["_auth_user_id"] == str(row.user_id)
    with pytest.raises(CommandError, match="seed_loadtest"):
        call_command("mint_loadtest_sessions", "--count", "9", "--ip", ip, "--user-agent", ua)
    for bad in ("0", "2001"):
        with pytest.raises(CommandError, match="--count"):
            call_command("mint_loadtest_sessions", "--count", bad, "--ip", ip, "--user-agent", ua)
    # One summary row (SERVICE:loadtest), no per-session rows, nothing secret in it.
    summary = AuditLog.objects.filter(action="loadtest.sessions.mint")
    assert summary.count() == 1 and summary.get().actor_role == "SERVICE:loadtest" and summary.get().object_id == "3"
    # Only load-test students got sessions: no demo staff or student.
    assert not UserSession.objects.exclude(user__email__endswith="@loadtest.securelearn.invalid").exists()


@pytest.mark.django_db
def test_minted_cookie_pair_passes_middleware_and_refresh_returns_200(seed_env):
    from django.conf import settings
    from rest_framework.test import APIClient

    _seed()
    call_command("seed_loadtest", "--students", "1", stdout=io.StringIO())
    out = io.StringIO()
    ua, ip = "SecureLearn-k6/1.0", "172.31.250.10"
    call_command("mint_loadtest_sessions", "--count", "1", "--ip", ip, "--user-agent", ua, stdout=out)
    minted = json.loads(out.getvalue())[0]
    client = APIClient(enforce_csrf_checks=True, HTTP_USER_AGENT=ua, REMOTE_ADDR=ip)
    client.cookies[settings.SESSION_COOKIE_NAME] = minted["session"]
    client.cookies[settings.REFRESH_COOKIE_NAME] = minted["refresh"]
    csrf = client.get("/api/v1/csrf/").json()["csrfToken"]
    response = client.post("/api/v1/auth/refresh/", {}, format="json", HTTP_X_CSRFTOKEN=csrf)
    assert response.status_code == 200, response.content
    token = response.json()["access_token"]
    me = client.get("/api/v1/auth/me/", HTTP_AUTHORIZATION=f"Bearer {token}")
    assert me.status_code == 200
    # A different browser family from the one the sessions were minted for is device drift, not a free pass.
    other = APIClient(HTTP_USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0", REMOTE_ADDR=ip)
    other.cookies[settings.SESSION_COOKIE_NAME] = minted["session"]
    assert other.get("/api/v1/auth/me/", HTTP_AUTHORIZATION=f"Bearer {token}").status_code == 401
