"""Transcript CSV and PDF exports and Ed25519-signed, publicly verifiable transcripts (WP4c, WP4d, D36)."""

import base64
import csv
import io
import json
import re

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from django.conf import settings
from django.core.cache import cache
from django.urls import reverse
from rest_framework.test import APIClient

from apps.audit.models import AuditLog
from apps.records import pdf as pdf_module
from apps.records import signing
from apps.records.models import IssuedTranscript

from .test_api_records import make_final

pytestmark = pytest.mark.django_db


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@pytest.fixture
def graded(world):
    make_final(world, world.student, world.offering_cs, "72.00")
    make_final(world, world.student, world.offering_math, "30.00")
    return world


def _pdf(world, client_for):
    res = client_for(world.student).get(reverse("records:my-transcript-pdf"))
    assert res.status_code == 200, res.content
    return res


def _tamper(pk, **fields):
    """Edit a stored row behind the application's back. On Postgres the immutability trigger (L6) is switched off
    for the statement, exactly what an attacker with superuser access could do and what verify() must survive."""
    from django.db import connection

    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:
            cursor.execute("SET session_replication_role = replica")
    IssuedTranscript.objects.filter(pk=pk).update(**fields)
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:
            cursor.execute("SET session_replication_role = DEFAULT")


def _verify(client, row, sha=None, tid=None):
    return client.post(reverse("records:transcript-verify"),
                       {"transcript_id": str(tid or row.pk), "sha256": sha or row.sha256}, format="json")


# --------------------------------------------------------------------------- CSV
def test_csv_is_scoped_to_self_and_has_the_agreed_header(graded, world, client_for):
    make_final(world, world.student_other, world.offering_math, "88.00")
    res = client_for(world.student).get(reverse("records:my-transcript-csv"))
    assert res.status_code == 200
    assert res["Content-Type"] == "text/csv; charset=utf-8"
    assert re.fullmatch(r'attachment; filename="transcript-\d{8}\.csv"', res["Content-Disposition"])
    rows = list(csv.reader(io.StringIO(res.content.decode("utf-8"))))
    assert rows[0] == ["term", "course_code", "course_title", "credits", "score", "passed"]
    assert {r[1] for r in rows[1:]} == {"CS101", "MA101"} and len(rows) == 3
    by_code = {r[1]: r for r in rows[1:]}
    assert by_code["CS101"][4] == "72.00" and by_code["CS101"][5] == "True"
    assert by_code["MA101"][5] == "False"
    assert "88.00" not in res.content.decode()  # another student's grade never appears


def test_csv_neutralises_formula_injection(graded, world, client_for):
    course = world.offering_cs.course
    course.title = '=HYPERLINK("http://evil.example","x")'
    course.save()
    body = client_for(world.student).get(reverse("records:my-transcript-csv")).content.decode()
    assert "'=HYPERLINK" in body
    assert "\r\n=HYPERLINK" not in body and ',=HYPERLINK' not in body


def test_csv_is_audited_without_content(graded, world, client_for):
    client_for(world.student).get(reverse("records:my-transcript-csv"))
    entry = AuditLog.objects.filter(action="transcript.export").latest("id")
    assert entry.object_type == "transcript.csv" and entry.object_id == str(world.student.pk)
    assert entry.actor_id == world.student.pk


def test_exports_need_the_student_permission_and_have_no_user_parameter(graded, world, client_for):
    for name in ("records:my-transcript-csv", "records:my-transcript-pdf"):
        assert APIClient().get(reverse(name)).status_code == 401
        assert client_for(world.auditor).get(reverse(name)).status_code == 403
        assert client_for(world.student).get(reverse(name) + f"?user_id={world.student_other.pk}").status_code == 400
    # there is no route to export somebody else's file
    assert client_for(world.student).get(f"/api/v1/records/transcripts/{world.student_other.pk}/csv/").status_code == 404
    assert client_for(world.student).get(f"/api/v1/records/transcripts/{world.student_other.pk}/pdf/").status_code == 404


def test_export_throttle_scope_is_set():
    from apps.records import views

    assert views.MyTranscriptCsvView.throttle_scope == "export"
    assert views.MyTranscriptPdfView.throttle_scope == "export"
    assert views.VerifyTranscriptView.throttle_scope == "verify"
    assert settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]["verify"] == "30/hour"


# --------------------------------------------------------------------------- PDF and signature
def test_pdf_is_created_signed_and_verifies_with_the_published_key(graded, world, client_for):
    res = _pdf(world, client_for)
    assert res.content.startswith(b"%PDF-")
    assert res["Content-Type"] == "application/pdf"
    assert re.fullmatch(r'attachment; filename="transcript-\d{8}\.pdf"', res["Content-Disposition"])
    row = IssuedTranscript.objects.get(student=world.student)
    assert row.revoked_at is None and len(row.sha256) == 64
    keys = APIClient().get(reverse("records:transcript-public-keys")).json()["keys"]
    assert len(keys) == 1 and keys[0]["kid"] == row.kid
    assert set(keys[0]) == {"kty", "crv", "x", "kid", "alg", "use"} and keys[0]["crv"] == "Ed25519"
    Ed25519PublicKey.from_public_bytes(_b64d(keys[0]["x"])).verify(_b64d(row.signature), row.payload.encode("utf-8"))
    payload = json.loads(row.payload)
    assert payload["v"] == 1 and payload["type"] == "securelearn.transcript"
    assert payload["transcript_id"] == str(row.pk) and payload["student"]["id"] == str(world.student.pk)
    assert payload["credits_passed"] == 15 and {r["course_code"] for r in payload["rows"]} == {"CS101", "MA101"}
    assert row.payload.encode("utf-8") == signing.canonical(payload)
    entry = AuditLog.objects.filter(action="transcript.export", object_type="transcript.pdf").latest("id")
    assert entry.object_id == str(row.pk)


def test_public_keys_never_expose_the_jwt_key(client_for, world):
    from apps.accounts.services import tokens

    keys = APIClient().get(reverse("records:transcript-public-keys")).json()["keys"]
    assert keys[0]["kid"] != tokens.signing_key()[0]


def test_pdf_handles_non_latin_names_and_long_titles(graded, world, client_for):
    world.student.full_name = "Zoë Łukasz \u0645\u062d\u0645\u062f \u5f20\u4f1f"
    world.student.save()
    world.offering_cs.course.title = "T" * 400
    world.offering_cs.course.save()
    assert _pdf(world, client_for).content.startswith(b"%PDF-")


def test_pdf_qr_url_carries_the_id_and_hash_in_the_fragment(graded, world, client_for):
    _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    url = pdf_module.verification_url(row)
    assert url == f"{settings.FRONTEND_ORIGIN.rstrip('/')}/verify-transcript#id={row.pk}&h={row.sha256}"


def test_pdf_never_uses_write_html():
    import pathlib

    assert "write_html" not in pathlib.Path(pdf_module.__file__).read_text(encoding="utf-8").replace(
        "``write_html``", "")


# --------------------------------------------------------------------------- verification
def test_verify_valid_pair(graded, world, client_for):
    _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    res = _verify(APIClient(), row)  # public: no login
    assert res.status_code == 200
    body = res.json()
    assert body["valid"] is True and body["student_name"] == world.student.full_name
    assert body["credits_passed"] == 15 and body["kid"] == row.kid
    assert body["issued_at"] == json.loads(row.payload)["issued_at"]
    # H1: the signed content itself, so a reader can compare every line with the document
    payload = json.loads(row.payload)
    assert body["rows"] == payload["rows"] and len(body["rows"]) == 2
    assert set(body["rows"][0]) == {"term", "course_code", "course_title", "credits", "score", "passed"}
    assert body["transcript_id"] == str(row.pk) == payload["transcript_id"]
    assert body["student_id"] == str(world.student.pk) and body["pass_mark"] == payload["pass_mark"]
    assert body["issuer"] == settings.JWT_ISSUER
    assert set(body) == {"valid", "transcript_id", "issuer", "issued_at", "student_id", "student_name", "pass_mark",
                         "rows", "credits_passed", "kid"}
    assert AuditLog.objects.filter(action="transcript.verify", outcome="SUCCESS", object_id=str(row.pk)).exists()


def test_verify_rejects_wrong_hash_unknown_id_revoked_and_tampered(graded, world, client_for):
    import uuid

    from django.utils import timezone

    _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    anon = APIClient()
    assert _verify(anon, row, sha="0" * 64).json() == {"valid": False}
    assert _verify(anon, row, tid=uuid.uuid4()).json() == {"valid": False}
    # DENIED audit rows are written at most once per network prefix per minute (L4)
    assert AuditLog.objects.filter(action="transcript.verify", outcome="DENIED").count() == 1
    cache.clear()
    _verify(anon, row, sha="1" * 64)
    assert AuditLog.objects.filter(action="transcript.verify", outcome="DENIED").count() == 2
    # tampered payload: edit the stored row (names, scores) while keeping the published hash
    original = row.payload
    _tamper(row.pk, payload=original.replace("72.00", "99.00"))
    assert _verify(anon, row).json() == {"valid": False}
    # tampered payload AND recomputed hash: the signature no longer matches
    import hashlib

    forged = original.replace("72.00", "99.00")
    _tamper(row.pk, payload=forged, sha256=hashlib.sha256(forged.encode()).hexdigest())
    forged_row = IssuedTranscript.objects.get(pk=row.pk)
    assert _verify(anon, forged_row).json() == {"valid": False}
    # restore, then revoke
    _tamper(row.pk, payload=original, sha256=row.sha256)
    assert _verify(anon, row).json()["valid"] is True
    IssuedTranscript.objects.filter(pk=row.pk).update(revoked_at=timezone.now())
    assert _verify(anon, row).json() == {"valid": False}


def test_verify_input_is_strict(graded, world, client_for):
    _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    anon = APIClient()
    url = reverse("records:transcript-verify")
    assert anon.post(url, {"transcript_id": "nope", "sha256": row.sha256}, format="json").status_code == 400
    assert anon.post(url, {"transcript_id": str(row.pk), "sha256": row.sha256.upper()}, format="json").status_code == 400
    assert anon.post(url, {"transcript_id": str(row.pk), "sha256": "abc"}, format="json").status_code == 400
    assert anon.post(url, {"transcript_id": str(row.pk), "sha256": row.sha256, "x": 1}, format="json").status_code == 400
    assert anon.get(url).status_code == 405


def test_verify_enforces_csrf_for_browsers(graded, world, client_for):
    _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    res = APIClient(enforce_csrf_checks=True).post(
        reverse("records:transcript-verify"), {"transcript_id": str(row.pk), "sha256": row.sha256}, format="json")
    assert res.status_code == 403 and res.json()["error"]["code"] == "csrf_failed"


def test_signing_verify_function_rejects_foreign_kid_and_bad_signature(graded, world, client_for):
    _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    assert signing.verify(row) is True
    row.kid = "someone-else"
    assert signing.verify(row) is False
    row.kid = signing.signing_key()[0]
    row.signature = "AAAA"
    assert signing.verify(row) is False
    row.signature = "!!!not base64!!!"
    assert signing.verify(row) is False


def test_each_pdf_download_issues_a_new_transcript(graded, world, client_for):
    client = client_for(world.student)
    client.get(reverse("records:my-transcript-pdf"))
    client.get(reverse("records:my-transcript-pdf"))
    assert IssuedTranscript.objects.filter(student=world.student).count() == 2


def test_erasure_revokes_issued_transcripts_but_keeps_the_record(graded, world, client_for):
    from apps.privacy.services import anonymise_user

    _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    anonymise_user(world.student)
    row.refresh_from_db()
    assert row.revoked_at is not None and row.payload
    assert _verify(APIClient(), row).json() == {"valid": False}


# --------------------------------------------------------------------------- pdf attachment, throttle, rotation
def test_pdf_embeds_the_canonical_payload_and_prints_the_issuer(graded, world, client_for):
    import re as _re
    import zlib

    res = _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    assert b"/EmbeddedFile" in res.content and b"transcript.json" in res.content
    raw = _re.findall(rb"stream\r?\n(.*?)\r?\nendstream", res.content, _re.S)
    streams = []
    for blob in raw:
        try:
            streams.append(zlib.decompress(blob))
        except zlib.error:
            continue
    body = row.payload.encode("utf-8")
    assert body in res.content or body in streams  # the exact signed bytes travel inside the PDF


def test_long_titles_are_wrapped_not_truncated(graded, world):
    from apps.records import pdf as pdf_mod

    title = "Advanced topics in secure distributed " * 8
    world.offering_cs.course.title = title
    world.offering_cs.course.save()
    from apps.records import services

    row = signing.issue(world.student, services.build_transcript(
        world.student, services.student_enrolments(world.student.pk)))
    assert title in row.payload  # the signed rows hold the full title
    assert pdf_mod.render(row).startswith(b"%PDF-")
    assert not hasattr(pdf_mod, "_fit")  # no truncating helper: titles wrap


def test_verify_throttle_is_30_per_hour_keyed_on_the_network_prefix(graded, world, client_for, monkeypatch):
    from apps.accounts import throttles
    from apps.records import views

    monkeypatch.setattr(throttles.NetworkPrefixScopedThrottle, "THROTTLE_RATES", {"verify": "3/hour"})
    monkeypatch.setattr(views.VerifyTranscriptView, "throttle_classes", [throttles.NetworkPrefixScopedThrottle])
    cache.clear()
    _pdf(world, client_for)
    row = IssuedTranscript.objects.get(student=world.student)
    url = reverse("records:transcript-verify")
    body = {"transcript_id": str(row.pk), "sha256": row.sha256}

    def hit(ip):
        return APIClient().post(url, body, format="json", REMOTE_ADDR=ip).status_code

    assert [hit("2001:db8:1:1::1"), hit("2001:db8:1:1::2"), hit("2001:db8:1:1:ffff::3")] == [200, 200, 200]
    assert hit("2001:db8:1:1:aaaa::4") == 429  # the whole /64 shares one bucket
    assert hit("2001:db8:1:2::1") == 200  # another /64 is a different client
    assert hit("203.0.113.9") == 200


def test_retired_public_keys_still_verify_and_are_listed(graded, world, client_for, settings):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    _pdf(world, client_for)
    old_row = IssuedTranscript.objects.get(student=world.student)
    old_public = serialization.load_pem_private_key(
        settings.TRANSCRIPT_SIGNING_KEY.encode(), password=None).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    # rotate: a brand-new current key, the old public key in the bundle
    settings.TRANSCRIPT_SIGNING_KEY = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    settings.TRANSCRIPT_PREVIOUS_PUBLIC_KEYS = old_public
    assert _verify(APIClient(), old_row).json()["valid"] is True  # signed by the retired key
    keys = APIClient().get(reverse("records:transcript-public-keys")).json()["keys"]
    assert len(keys) == 2 and keys[0]["kid"] != old_row.kid and keys[1]["kid"] == old_row.kid
    _pdf(world, client_for)  # new transcripts use the new key
    new_row = IssuedTranscript.objects.filter(student=world.student).exclude(pk=old_row.pk).get()
    assert new_row.kid == keys[0]["kid"] and _verify(APIClient(), new_row).json()["valid"] is True
    # revocation by kid: drop the retired key from the bundle and those transcripts stop verifying
    settings.TRANSCRIPT_PREVIOUS_PUBLIC_KEYS = ""
    assert _verify(APIClient(), old_row).json() == {"valid": False}
    assert len(APIClient().get(reverse("records:transcript-public-keys")).json()["keys"]) == 1
