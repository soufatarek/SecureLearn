"""DENIED/ERROR audit entries recorded while the view transaction is open must not be written on
the separate audit connection until that transaction is over: the audit_logs.actor_id FK needs
KEY SHARE on the user row at COMMIT, which deadlocks against a FOR UPDATE held by the view."""

import time
from unittest import mock

import pytest
from django.db import OperationalError, connections, transaction
from django.test import override_settings

from apps.accounts.models import User
from apps.audit import services
from apps.audit.models import AuditLog, Outcome
from apps.audit.services import flush_pending, record


@pytest.fixture
def buffer():
    token = services._pending.set([])
    yield services._pending.get()
    services._pending.reset(token)


# --- branch logic (SQLite-safe: _write is patched, the alias setting is faked) ---------------
@pytest.mark.django_db
def test_separate_alias_denied_in_txn_is_buffered_then_flushed(buffer):
    with override_settings(AUDIT_DB_ALIAS="audit"), mock.patch.object(services, "_write") as write:
        with transaction.atomic():
            record("test.denied", outcome=Outcome.DENIED)
            write.assert_not_called()
            assert len(buffer) == 1 and buffer[0]["outcome"] == Outcome.DENIED
        write.assert_not_called()  # still buffered after the view transaction ends
        flush_pending()
        write.assert_called_once()
        assert write.call_args[0][0]["action"] == "test.denied" and not buffer


def test_separate_alias_denied_without_txn_writes_immediately(buffer):
    # No django_db: no transaction is open (management command / Celery shape).
    with override_settings(AUDIT_DB_ALIAS="audit"), mock.patch.object(services, "_write") as write:
        record("test.no_txn", outcome=Outcome.DENIED)
        assert write.call_count == 1 and not buffer


@pytest.mark.django_db
def test_separate_alias_denied_without_buffer_writes_immediately():
    token = services._pending.set(None)  # no per-request buffer
    try:
        with override_settings(AUDIT_DB_ALIAS="audit"), mock.patch.object(services, "_write") as write:
            with transaction.atomic():
                record("test.no_buffer", outcome=Outcome.DENIED)
            assert write.call_count == 1
    finally:
        services._pending.reset(token)


@pytest.mark.django_db
def test_separate_alias_success_still_uses_on_commit(buffer):
    with override_settings(AUDIT_DB_ALIAS="audit"), mock.patch.object(services, "_write") as write:
        with mock.patch.object(transaction, "on_commit") as on_commit:
            with transaction.atomic():
                record("test.ok")
            on_commit.assert_called_once()
        write.assert_not_called()
        assert not buffer


# --- real deadlock regression (needs PostgreSQL; see test_postgres_controls for the setup) ---
@pytest.fixture
def audit_alias(db):
    if connections["default"].vendor != "postgresql":
        pytest.skip("PostgreSQL-only control (run via docker compose)")
    # Test settings have one connection; register a production-style second one for this test only.
    # It is deliberately not added to settings.DATABASES, which Django's test-case guards would block.
    default = connections["default"]
    connections["audit"] = type(default)({**default.settings_dict, "ATOMIC_REQUESTS": False}, "audit")
    with override_settings(AUDIT_DB_ALIAS="audit"):
        yield "audit"
    connections["audit"].close()
    del connections["audit"]


@pytest.mark.postgres
@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_denied_with_row_lock_held_does_not_deadlock(world, audit_alias, buffer):
    user = User.objects.get(pk=world.student.pk)
    started = time.monotonic()
    with transaction.atomic():
        User.objects.select_for_update().get(pk=user.pk)  # e.g. lock_and_refresh_lockout
        record("test.deadlock_regression", actor=user, outcome=Outcome.DENIED)
    flush_pending()  # what AuditFlushMiddleware does after the view transaction
    assert time.monotonic() - started < 5
    assert AuditLog.objects.using(audit_alias).filter(action="test.deadlock_regression",
                                                      outcome=Outcome.DENIED).count() == 1


@pytest.mark.postgres
@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_audit_write_lock_conflict_fails_fast_instead_of_freezing(world, audit_alias):
    user = User.objects.get(pk=world.student.pk)
    started = time.monotonic()
    with transaction.atomic():
        User.objects.select_for_update().get(pk=user.pk)
        with pytest.raises(OperationalError):  # lock_timeout on the audit connection
            services._write({"ts": services.timezone.now(), "actor_id": user.pk, "actor_role": "",
                             "action": "test.lock_timeout", "object_type": "", "object_id": "",
                             "ip": None, "outcome": Outcome.DENIED})
    assert time.monotonic() - started < 15


@pytest.mark.postgres
@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_no_key_update_lock_does_not_block_audit_write(world, audit_alias):
    user = User.objects.get(pk=world.student.pk)
    started = time.monotonic()
    with transaction.atomic():
        User.objects.select_for_update(no_key=True).get(pk=user.pk)  # FOR NO KEY UPDATE: no clash with FK KEY SHARE
        services._write({"ts": services.timezone.now(), "actor_id": user.pk, "actor_role": "",
                         "action": "test.no_key", "object_type": "", "object_id": "",
                         "ip": None, "outcome": Outcome.DENIED})
    assert time.monotonic() - started < 3
    assert AuditLog.objects.using(audit_alias).filter(action="test.no_key").count() == 1


# --- HTTP-level regression: the real middleware stack, ATOMIC_REQUESTS and a separate audit connection ---
# A staff user in an enrolment-only session (MFA_REQUIRED_FOR_STAFF) is refused at a step-up that holds
# the user row FOR NO KEY UPDATE; the DENIED entry must reach the audit connection without a deadlock
# and without leaving the lock behind.
def _staff_enrolment_client(world, settings):
    from rest_framework.test import APIClient

    from apps.accounts.tests.test_api_helpers import API, PASSWORD, login

    settings.MFA_REQUIRED_FOR_STAFF = True
    staff = world.registrar
    staff.set_password(PASSWORD)
    staff.save()
    client = APIClient()
    res = login(client, email=staff.email)
    assert res.status_code == 200, res.content
    return staff, client, API, PASSWORD


def _wrong_totp_enrolment_code(client, api, password, staff):
    from apps.accounts.tests.test_api_helpers import totp_code

    secret = client.post(api + "mfa/totp/setup/", {}, format="json").json()["secret"]
    return client.post(api + "mfa/totp/confirm/", {"code": totp_code(secret), "password": password,
                                                   "enrolment_code": "not-the-emailed-code"}, format="json")


def _wrong_totp_password(client, api, password, staff):
    from apps.accounts.tests.test_api_helpers import totp_code

    secret = client.post(api + "mfa/totp/setup/", {}, format="json").json()["secret"]
    return client.post(api + "mfa/totp/confirm/", {"code": totp_code(secret), "password": "Wrong-Password-1"},
                       format="json")


def _wrong_webauthn_enrolment_code(client, api, password, staff):
    assert client.post(api + "mfa/webauthn/register/options/", {}, format="json").status_code == 200
    return client.post(api + "mfa/webauthn/register/verify/",
                       {"credential": {"id": "x"}, "password": password, "enrolment_code": "not-the-emailed-code"},
                       format="json")


def _malformed_webauthn_credential(client, api, password, staff):
    from apps.accounts.tests.test_api_helpers import issue_enrolment_code

    code = issue_enrolment_code(staff)  # right code: the refusal comes from the credential itself
    assert client.post(api + "mfa/webauthn/register/options/", {}, format="json").status_code == 200
    return client.post(api + "mfa/webauthn/register/verify/",
                       {"credential": {"id": "x", "rawId": "x", "type": "public-key", "response": {}},
                        "password": password, "enrolment_code": code}, format="json")


def _wrong_webauthn_password(client, api, password, staff):
    assert client.post(api + "mfa/webauthn/register/options/", {}, format="json").status_code == 200
    return client.post(api + "mfa/webauthn/register/verify/",
                       {"credential": {"id": "x"}, "password": "Wrong-Password-1"}, format="json")


def _wrong_password_change(client, api, password, staff):
    return client.post(api + "password/change/", {"current_password": "Wrong-Password-1",
                                                  "new_password": "An0ther-Long-Passphrase-42"}, format="json")  # gitleaks:allow (test value)


HTTP_DENIED_CASES = [
    ("mfa.totp.enrol", _wrong_totp_enrolment_code),
    ("mfa.totp.enrol", _wrong_totp_password),
    ("mfa.webauthn.enrol", _wrong_webauthn_enrolment_code),
    ("mfa.webauthn.enrol", _malformed_webauthn_credential),
    ("mfa.webauthn.enrol", _wrong_webauthn_password),
    ("auth.password_change", _wrong_password_change),
]


@pytest.mark.postgres
@pytest.mark.parametrize("action,attempt", HTTP_DENIED_CASES, ids=[c[1].__name__.lstrip("_") for c in HTTP_DENIED_CASES])
@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_http_denied_step_up_in_enrolment_session_does_not_deadlock(world, audit_alias, settings, action, attempt):
    from django.core.cache import cache

    cache.clear()
    staff, client, api, password = _staff_enrolment_client(world, settings)
    denied = AuditLog.objects.using(audit_alias).filter(action=action, outcome=Outcome.DENIED, actor_id=staff.pk)
    before = denied.count()

    started = time.monotonic()
    res = attempt(client, api, password, staff)
    assert time.monotonic() - started < 5
    assert 400 <= res.status_code < 500, res.content

    # No lock left behind: another connection can take the row immediately (NOWAIT raises otherwise).
    with transaction.atomic(using=audit_alias):
        User.objects.using(audit_alias).select_for_update(nowait=True).get(pk=staff.pk)
    assert denied.count() == before + 1
    cache.clear()
