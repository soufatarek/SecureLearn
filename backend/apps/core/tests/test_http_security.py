import json
import logging

import pytest
from rest_framework.test import APIClient

from apps.accounts.models import UserSession
from apps.core.logging import JSONFormatter, RedactionFilter, RequestContextFilter

pytestmark = [pytest.mark.django_db, pytest.mark.urls("apps.core.tests.urls")]


def test_health_and_request_id(api_client):
    response = api_client.get("/api/v1/health/")
    assert response.status_code == 200
    assert len(response["X-Request-ID"]) >= 8
    assert response["Cache-Control"] == "no-store"
    assert "default-src 'none'" in response["Content-Security-Policy"]
    assert response["X-Frame-Options"] == "DENY"
    assert response["X-Content-Type-Options"] == "nosniff"
    assert "camera=()" in response["Permissions-Policy"]


def test_malicious_request_id_replaced(api_client):
    response = api_client.get("/api/v1/health/", HTTP_X_REQUEST_ID="bad\r\nSet-Cookie: x=y")
    assert "\n" not in response["X-Request-ID"] and "Set-Cookie" not in response["X-Request-ID"]


def test_json_404_and_generic_500(api_client):
    response = api_client.get("/api/v1/nope/")
    assert response.status_code == 404 and response.json()["error"]["code"] == "not_found"
    response = api_client.get("/probe/boom/")
    assert response.status_code == 500
    body = response.json()["error"]
    assert body["code"] == "server_error" and body["request_id"]
    assert "hunter2" not in response.content.decode() and "RuntimeError" not in response.content.decode()


def test_anonymous_post_requires_csrf(csrf_client):
    assert csrf_client.post("/probe/public-post/", {}, format="json").status_code == 403
    token = csrf_client.get("/api/v1/csrf/").json()["csrfToken"]
    ok = csrf_client.post("/probe/public-post/", {}, format="json", HTTP_X_CSRFTOKEN=token)
    assert ok.status_code == 200


def test_json_only(client_for, world):
    response = client_for(world.sysadmin).post("/probe/public-post/", "a=b",
                                               content_type="application/x-www-form-urlencoded")
    assert response.status_code == 415


def test_body_over_1mb_rejected(api_client):
    response = api_client.generic("POST", "/probe/public-post/", "x" * (1024 * 1024 + 1),
                                  content_type="application/json")
    assert response.status_code == 413


def test_force_login_without_registered_session_is_rejected(world):
    client = APIClient()
    client.force_login(world.auditor)  # bypasses start_session -> no sessions row
    assert client.get("/probe/self/").status_code == 401


def test_revoked_session_is_rejected(client_for, world):
    client = client_for(world.auditor)
    assert client.get("/probe/self/").status_code == 200
    UserSession.objects.filter(user=world.auditor).update(revoked_at="2000-01-01T00:00:00Z")
    assert client.get("/probe/self/").status_code == 401


def test_absolute_session_timeout(client_for, world, settings):
    client = client_for(world.auditor)
    settings.SESSION_ABSOLUTE_TIMEOUT_SECONDS = -1
    assert client.get("/probe/self/").status_code == 401


def test_suspended_user_session_dies(client_for, world):
    client = client_for(world.auditor)
    world.auditor.status = "SUSPENDED"
    world.auditor.save()
    assert client.get("/probe/self/").status_code == 401


def test_log_redaction():
    record = logging.makeLogRecord({
        "name": "t", "levelno": logging.INFO, "levelname": "INFO",
        "msg": "login password=%s token: abc123 ok", "args": ("hunter2",),
        "session_key": "s3cr3t", "national_id": "29001011234567", "event": "auth.login",
    })
    RequestContextFilter().filter(record)
    RedactionFilter().filter(record)
    line = JSONFormatter().format(record)
    payload = json.loads(line)
    assert "hunter2" not in line and "abc123" not in line and "s3cr3t" not in line and "2900101" not in line
    assert payload["event"] == "auth.login" and payload["ts"].endswith("+00:00")
