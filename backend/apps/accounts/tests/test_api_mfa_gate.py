"""MFA_REQUIRED_FOR_STAFF: a staff password-only session is enrolment-only (SPEC 8.1).

IsActiveUser refuses staff without a factor (403 ``mfa_required``) unless the view opts out with
``mfa_enrolment_allowed = True``; the opt-outs are exactly what the SPA's /account/security page uses.
"""

import uuid

import pytest
from rest_framework.test import APIClient

from apps.accounts import views
from apps.accounts.models import MfaFactor, UserProfile
from apps.audit.models import AuditLog
from apps.privacy.models import DataSubjectRequest
from apps.rbac.permissions import IsActiveUser

from .test_api_helpers import (  # noqa: F401
    API,
    NEW_PASSWORD,
    PASSWORD,
    clear_state,
    emailed_enrolment_code,
    login,
    totp_code,
)

pytestmark = pytest.mark.django_db

ALLOWLIST = {
    "LogoutView", "MeView", "FactorListView", "TotpSetupView", "TotpConfirmView", "WebAuthnRegisterOptionsView",
    "WebAuthnRegisterVerifyView", "SessionListView", "SessionDetailView", "SessionRevokeOthersView",
    "PasswordChangeView", "EnrolmentCodeRequestView",
}

# (method, path, body) that a staff password-only session must NOT reach.
DENIED = [
    ("get", API + "me/profile/", None),
    ("patch", API + "me/profile/", {"phone": "0100"}),
    ("delete", API + f"mfa/factors/{uuid.uuid4()}/", {"password": PASSWORD}),
    ("get", "/api/v1/delivery/messages/?box=inbox", None),
    ("get", "/api/v1/delivery/messages/?box=sent", None),
    ("get", "/api/v1/delivery/messages/contacts/", None),
    ("get", "/api/v1/privacy/dsr/", None),
    ("post", "/api/v1/privacy/dsr/", {"type": "ERASURE", "details": "x"}),
    ("get", "/api/v1/privacy/consents/", None),
    ("post", "/api/v1/privacy/consents/", {"purpose": "ANALYTICS"}),
    ("post", "/api/v1/privacy/consents/ANALYTICS/withdraw/", None),
    ("post", "/api/v1/privacy/export/", {"password": PASSWORD}),
    ("get", "/api/v1/academics/faculties/", None),
]


@pytest.fixture
def mfa_on(settings):
    settings.MFA_REQUIRED_FOR_STAFF = True


def _set_password(user):
    user.set_password(PASSWORD)
    user.save()
    return user


def _password_login(user) -> APIClient:
    client = APIClient()
    res = login(client, email=user.email)
    assert res.status_code == 200, res.content
    return client


def _call(client, method, path, body):
    return getattr(client, method)(path, body, format="json") if body is not None else getattr(client, method)(path)


@pytest.fixture
def staff(world, mfa_on):
    UserProfile.objects.create(user=world.registrar, national_id="29001011234567", phone="01000000000",
                               address="Secret street 1", date_of_birth="1980-01-01")
    return _set_password(world.registrar)


def test_allowlist_is_exactly_the_security_page_endpoints():
    from django.urls import URLPattern, URLResolver, get_resolver

    def walk(patterns):
        for p in patterns:
            if isinstance(p, URLResolver):
                yield from walk(p.url_patterns)
            elif isinstance(p, URLPattern):
                yield getattr(p.callback, "cls", None)

    marked = {c.__name__ for c in walk(get_resolver().url_patterns)
              if c is not None and getattr(c, "mfa_enrolment_allowed", False)}
    assert marked == ALLOWLIST
    assert getattr(IsActiveUser, "mfa_enrolment_allowed", False) is False  # never on the base classes
    assert not getattr(views.SelfView, "mfa_enrolment_allowed", False)
    assert not getattr(views.SelfAuthView, "mfa_enrolment_allowed", False)


def test_staff_password_only_session_is_refused_everywhere_else(staff):
    client = _password_login(staff)
    for method, path, body in DENIED:
        res = _call(client, method, path, body)
        assert res.status_code == 403, (method, path, res.status_code)
        assert res.json()["error"]["code"] == "mfa_required", (method, path)
        # The 403 body carries a random request_id (uuid4 hex). Searching the raw body for the national-ID
        # digits "4567" therefore matched it by chance (about 1 run in 150) and made this test flaky. Check the
        # fields that could hold profile data, without the random id: the same assertion, deterministic.
        error = {k: v for k, v in res.json()["error"].items() if k != "request_id"}
        assert set(res.json()) == {"error"} and "Secret street" not in str(error) and "4567" not in str(error)
        assert "Secret street" not in res.content.decode()
    assert not DataSubjectRequest.objects.filter(user=staff).exists()  # ERASURE was not filed
    assert AuditLog.objects.filter(action="authz.denied.mfa_required", actor_id=staff.pk,
                                   outcome="DENIED").count() >= len(DENIED)


def test_staff_password_only_session_reaches_every_allowlisted_endpoint(staff, monkeypatch):
    from apps.accounts.services import mfa as mfa_service

    client = _password_login(staff)
    me = client.get(API + "me/")
    assert me.status_code == 200
    assert me.json()["mfa_enrolment_required"] is True and me.json()["mfa_enabled"] is False
    assert me.json()["roles"] == [] and me.json()["permissions"] == []  # nothing but the enrolment prompt
    assert set(me.json()) == {"id", "email", "full_name", "mfa_enabled", "mfa_enrolment_required", "roles",
                              "permissions"}  # no profile PII in the bootstrap payload
    assert client.get(API + "mfa/factors/").status_code == 200
    assert client.get(API + "sessions/").status_code == 200
    other = _password_login(staff)
    other_id = next(s["id"] for s in other.get(API + "sessions/").json() if s["current"])
    assert client.delete(API + f"sessions/{other_id}/").status_code == 204
    assert other.get(API + "me/").status_code == 401
    _password_login(staff)
    assert client.post(API + "sessions/revoke-others/", {}, format="json").json() == {"revoked": 1}
    assert client.post(API + "mfa/enrolment-code/", {}, format="json").status_code == 202
    assert client.post(API + "mfa/totp/setup/", {}, format="json").status_code == 200
    # Reaches the view (400 on a wrong code, not 403 at the permission layer).
    assert client.post(API + "mfa/totp/confirm/", {"code": "000000", "password": PASSWORD},
                       format="json").status_code == 400
    assert client.post(API + "mfa/webauthn/register/options/", {}, format="json").status_code == 200
    monkeypatch.setattr(mfa_service, "verify_registration_response",
                        lambda **kw: (_ for _ in ()).throw(ValueError("bad attestation")))
    assert client.post(API + "mfa/webauthn/register/verify/", {"credential": {"id": "x"}, "password": PASSWORD},
                       format="json").status_code == 400
    assert client.post(API + "password/change/", {"current_password": PASSWORD, "new_password": NEW_PASSWORD},
                       format="json").status_code == 204
    assert client.post(API + "logout/", {}, format="json").status_code == 204
    assert client.get(API + "me/").status_code == 401


def test_totp_enrolment_lifts_the_gate(staff):
    client = _password_login(staff)
    assert client.get(API + "me/profile/").status_code == 403
    secret = client.post(API + "mfa/totp/setup/", {}, format="json").json()["secret"]
    wrong_pw = client.post(API + "mfa/totp/confirm/", {"code": totp_code(secret), "password": "Wrong-Password-1"},
                           format="json")
    assert wrong_pw.status_code == 400 and not MfaFactor.objects.filter(user=staff).exists()
    # D26: the password alone does not bind the first factor of a staff account
    no_code = client.post(API + "mfa/totp/confirm/", {"code": totp_code(secret), "password": PASSWORD},
                          format="json")
    assert no_code.status_code == 400 and "enrolment_code" in no_code.json()["error"]["fields"]
    assert client.post(API + "mfa/enrolment-code/", {}, format="json").status_code == 202
    ok = client.post(API + "mfa/totp/confirm/", {"code": totp_code(secret, 1), "password": PASSWORD,
                                                 "enrolment_code": emailed_enrolment_code()}, format="json")
    assert ok.status_code == 201
    staff.refresh_from_db()
    assert staff.mfa_enabled is True
    assert client.get(API + "me/").json()["mfa_enrolment_required"] is False
    for path in (API + "me/profile/", "/api/v1/delivery/messages/?box=inbox", "/api/v1/delivery/messages/contacts/",
                 "/api/v1/privacy/dsr/", "/api/v1/privacy/consents/", "/api/v1/academics/faculties/"):
        assert client.get(path).status_code == 200, path
    # and the next sign-in needs the second factor
    fresh = APIClient()
    assert login(fresh, email=staff.email).json()["mfa_required"] is True


def test_students_are_unaffected(world, mfa_on):
    client = _password_login(_set_password(world.student))
    assert client.get(API + "me/").json()["mfa_enrolment_required"] is False
    for method, path, body in DENIED:
        res = _call(client, method, path, body)
        if "mfa/factors/" in path:  # random id: reaches the view, own rows only
            assert res.status_code == 404, path
        else:  # consents is granted just before withdraw/ in DENIED order
            assert res.status_code in (200, 201), (method, path, res.status_code)


def test_staff_unaffected_when_setting_is_off(world, settings):
    settings.MFA_REQUIRED_FOR_STAFF = False
    client = _password_login(_set_password(world.registrar))
    assert client.get(API + "me/").json()["mfa_enrolment_required"] is False
    assert client.get(API + "me/profile/").status_code == 200
    assert client.get("/api/v1/privacy/dsr/").status_code == 200


def test_public_endpoints_unaffected_for_enrolment_only_session(staff):
    client = _password_login(staff)
    assert client.get("/api/v1/health/").status_code == 200
    assert client.get("/api/v1/csrf/").status_code == 200
    assert client.get("/api/v1/privacy/notice/").status_code == 200
    assert client.post(API + "password/reset/", {"email": staff.email}, format="json").status_code == 202
    anonymous = APIClient()
    assert anonymous.get("/api/v1/health/").status_code == 200
    assert anonymous.get(API + "me/profile/").status_code == 401  # 401, not 403, without a session
