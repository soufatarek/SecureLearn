"""Coursework file uploads (WP2, D34): validation, sandboxed storage, submission rules.

The client's file name is display text only: it never reaches a path, a response header or a log line.
Files are stored under a random UUID with no extension, outside any web root, and are served only
through the authorised download endpoint once the antivirus scan says CLEAN."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import struct
import time
import unicodedata
import uuid
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings
from django.db import IntegrityError, connection, transaction
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError

from apps.academics.models import Enrolment, EnrolmentStatus, OfferingStatus, RoleInCourse
from apps.assessment.models import AssessmentType, Grade, ScanStatus, SubmissionFile
from apps.audit.services import record

from .errors import Conflict

logger = logging.getLogger("securelearn.security")

_CHUNK = 64 * 1024
# PDF names that run code, launch programs, submit data or embed files. Matched as whole names after decoding #xx
# escapes (so /J#61vaScript is caught), in the raw file and in every inflated object stream (/Type /ObjStm).
# /OpenAction is NOT listed: LaTeX (hyperref) and LibreOffice write "/OpenAction [page /Fit]" in almost every PDF, and
# an OpenAction that runs code still needs one of the action names below (/JavaScript, /Launch, /SubmitForm ...).
_PDF_ACTIVE_RE = re.compile(
    rb"/(?:JavaScript|JS|Launch|EmbeddedFile|XFA|AA|RichMedia|SubmitForm|ImportData|GoToE|Encrypt)"
    rb"(?![^\s()<>\[\]{}/%])")
_PDF_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)
_PDF_OBJSTM_RE = re.compile(rb"/Type\s*/ObjStm(?![^\s()<>\[\]{}/%])")
_PDF_OBJ_RE = re.compile(rb"\d+\s+\d+\s+obj\b")
_PDF_DICT_WINDOW = 64 * 1024
_PDF_INFLATE_TOTAL = 20 * 1024 * 1024
_PDF_INFLATE_RATIO = 200
# OOXML: relationship types that pull in code or controls, whatever their target.
_DOCX_REL_BAD = ("oleobject", "activex", "vbaproject")
# The only embedded objects accepted in word/embeddings/: macro-free OOXML packages (Word stores the data of every
# native chart there as an .xlsx). OLE objects (*.bin, e.g. Equation Editor exploits) and macro formats are refused.
_DOCX_EMBED_OK = (".xlsx", ".docx", ".pptx")
_DOCX_PART_MAX = 1024 * 1024  # [Content_Types].xml and *.rels larger than this are refused, never read partly
_REL_TAG_RE = re.compile(r"<(?:\w+:)?Relationship\b[^>]*>", re.I)
_XML_ATTR_RE = re.compile(r"""([\w:]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
# External targets allowed besides hyperlinks: a local template path (Word records the template a document was made
# from as file:///X:\...). Remote templates/frames/images (http, https, UNC \\host, file://host) are refused.
_LOCAL_FILE_TARGET_RE = re.compile(r"^file:///[A-Za-z]:[\\/]")
_EOCD = b"PK\x05\x06"
_ZIP_MAX_CENTRAL_DIR = 2 * 1024 * 1024
_BAD_ZIP_NAME_RE = re.compile(r"^[A-Za-z]:")
_ZIP_MAX_ENTRIES = 1000
_ZIP_MAX_TOTAL = 100 * 1024 * 1024
_ZIP_MAX_RATIO = 200
_DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

# ext -> (canonical content type, declared part types accepted)
ALLOWED = {
    "pdf": ("application/pdf", {"application/pdf"}),
    "docx": (_DOCX, {_DOCX}),
    "zip": ("application/zip", {"application/zip", "application/x-zip-compressed"}),
}
CANONICAL_TYPE = {ext: spec[0] for ext, spec in ALLOWED.items()}

R_TYPE = "File type not allowed"
R_CONTENT = "File content does not match its type"
R_MACRO = "Macro-enabled documents are not accepted"
R_ACTIVE = "PDFs with active content are not accepted"
R_ARCHIVE = "Archive rejected"
R_SIZE = "File too large"
R_EXTERNAL = "Documents that load external content are not accepted"


@dataclass(frozen=True)
class ValidatedUpload:
    ext: str
    content_type: str
    size: int
    sha256: str
    original_filename: str


def _reject(reason: str):
    raise ValidationError({"file": [reason]})


# --------------------------------------------------------------------------- file names
def clean_filename(raw: str) -> str:
    """Display-safe name: basename after the last / or \\, NFC, control characters removed, whitespace
    collapsed, at most 255 characters. Raises ValidationError for an empty name or a NUL."""
    if not raw or "\0" in raw:
        _reject(R_TYPE)
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]
    name = unicodedata.normalize("NFC", name)
    name = "".join(ch for ch in name if not unicodedata.category(ch).startswith("C"))
    name = " ".join(name.split())
    if not name:
        _reject(R_TYPE)
    return name


def _extension_of(name: str) -> str:
    """The lowercased last suffix only: ``x.exe.pdf`` is a PDF and is content-checked as one."""
    suffix = os.path.splitext(name)[1].lower().lstrip(".")
    if suffix not in ALLOWED:
        _reject(R_TYPE)
    return suffix


# --------------------------------------------------------------------------- content checks
def _file_obj(uploaded_file):
    return getattr(uploaded_file, "file", uploaded_file)


def _decode_pdf_names(data: bytes) -> bytes:
    return _PDF_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), data)


def _is_object_stream(data: bytes, stream_start: int) -> bool:
    """True when the dictionary in front of the stream says /Type /ObjStm, or when no "N G obj" header is found in
    the 64 KiB before it (a dictionary padded to hide its /Type is inflated, conservatively)."""
    window = data[max(0, stream_start - _PDF_DICT_WINDOW):stream_start]
    headers = list(_PDF_OBJ_RE.finditer(window))
    if not headers:
        return True
    return _PDF_OBJSTM_RE.search(_decode_pdf_names(window[headers[-1].end():])) is not None


def _check_pdf(fh, size: int) -> None:
    fh.seek(0)
    if fh.read(5) != b"%PDF-":
        _reject(R_CONTENT)
    fh.seek(max(0, size - 1024))
    if b"%%EOF" not in fh.read(1024):
        _reject(R_CONTENT)
    fh.seek(0)
    data = fh.read(settings.SUBMISSION_UPLOAD_MAX_BYTES + 1)  # bounded by the size check that ran before
    if _PDF_ACTIVE_RE.search(_decode_pdf_names(data)):
        _reject(R_ACTIVE)
    budget = _PDF_INFLATE_TOTAL
    for match in _PDF_STREAM_RE.finditer(data):
        # Action names live in dictionaries, which are either in the raw file (checked above) or packed in object
        # streams. Page content, images and fonts cannot define actions and can inflate to tens of MB in an ordinary
        # PDF, so only object streams (or streams whose dictionary cannot be located) are inflated.
        if not _is_object_stream(data, match.start()):
            continue
        raw = match.group(1)
        inflater = zlib.decompressobj()
        try:
            out = inflater.decompress(raw, budget + 1)
        except zlib.error:
            continue  # not a Flate stream (or damaged): ClamAV still scans the raw file
        if len(out) > budget or (len(out) > 1024 * 1024 and len(out) / max(1, len(raw)) > _PDF_INFLATE_RATIO):
            _reject(R_CONTENT)
        budget -= len(out)
        if _PDF_ACTIVE_RE.search(_decode_pdf_names(out)):
            _reject(R_ACTIVE)


def _check_zip_directory(fh, size: int) -> None:
    """Read the end-of-central-directory record BEFORE zipfile parses the directory, so a huge entry count or
    directory is refused without allocating it."""
    tail = min(size, 65535 + 22)
    fh.seek(size - tail)
    blob = fh.read(tail)
    pos = blob.rfind(_EOCD)
    if pos < 0 or len(blob) - pos < 22:
        _reject(R_ARCHIVE)
    total, cd_size = struct.unpack_from("<H", blob, pos + 10)[0], struct.unpack_from("<I", blob, pos + 12)[0]
    if total == 0xFFFF or cd_size == 0xFFFFFFFF or total > _ZIP_MAX_ENTRIES or cd_size > _ZIP_MAX_CENTRAL_DIR:
        _reject(R_ARCHIVE)  # also refuses zip64 archives, which a coursework file never needs


def _unsafe_zip_name(name: str) -> bool:
    return (not name or name.startswith(("/", "\\")) or "\\" in name or _BAD_ZIP_NAME_RE.match(name) is not None
            or ".." in name.split("/") or "\0" in name)


def _read_whole_part(zf, info) -> bytes:
    """A small XML part, read completely. Larger than _DOCX_PART_MAX is a rejection: reading only a prefix would let
    padding hide whatever follows it."""
    if info.file_size > _DOCX_PART_MAX:
        _reject(R_CONTENT)
    with zf.open(info) as part:
        data = part.read(_DOCX_PART_MAX + 1)
    if len(data) > _DOCX_PART_MAX:  # the directory lied about the size
        _reject(R_CONTENT)
    return data


def _relationship_attrs(tag: str) -> dict[str, str]:
    attrs = {}
    for key, double, single in _XML_ATTR_RE.findall(tag):
        attrs[key.split(":")[-1].lower()] = double if double else single
    return attrs


def _check_relationships(xml: str) -> None:
    for tag in _REL_TAG_RE.findall(xml):
        attrs = _relationship_attrs(tag)
        rel_type = attrs.get("type", "").strip().lower()
        target = attrs.get("target", "").strip()
        if any(bad in rel_type for bad in _DOCX_REL_BAD) or "vbaproject" in target.lower():
            _reject(R_MACRO)
        if attrs.get("targetmode", "").strip().lower() != "external":
            continue
        # External targets: a visible hyperlink (judged by its Type attribute, never by text in the target), or a
        # local template path. Remote templates, frames and images load content when the document opens.
        if rel_type.endswith("/relationships/hyperlink"):
            continue
        if _LOCAL_FILE_TARGET_RE.match(target) and "\\\\" not in target[8:]:
            continue
        _reject(R_EXTERNAL)


def _check_docx_parts(zf, infos) -> None:
    by_name = {info.filename: info for info in infos}
    if len(by_name) != len(infos):  # duplicate part names: readers disagree on which copy wins
        _reject(R_CONTENT)
    if "[Content_Types].xml" not in by_name or "word/document.xml" not in by_name:
        _reject(R_CONTENT)
    for name in by_name:
        lowered = name.lower()
        if lowered.endswith("vbaproject.bin") or lowered.startswith("word/activex/"):
            _reject(R_MACRO)
        if lowered.startswith("word/embeddings/") and not lowered.endswith(_DOCX_EMBED_OK):
            _reject(R_MACRO)
    content_types = _read_whole_part(zf, by_name["[Content_Types].xml"]).lower()
    if b"macroenabled" in content_types or b"vbaproject" in content_types:
        _reject(R_MACRO)
    for info in infos:
        if info.filename.lower().endswith(".rels"):
            _check_relationships(_read_whole_part(zf, info).decode("utf-8", "replace"))


def _check_zip(fh, size: int, *, docx: bool) -> None:
    fh.seek(0)
    if fh.read(4) != b"PK\x03\x04":
        _reject(R_CONTENT)
    _check_zip_directory(fh, size)
    fh.seek(0)
    try:
        with zipfile.ZipFile(fh) as zf:  # never extracted: the central directory is all we read
            infos = zf.infolist()
            if len(infos) > _ZIP_MAX_ENTRIES:
                _reject(R_ARCHIVE)
            total = 0
            for info in infos:
                total += info.file_size
                if total > _ZIP_MAX_TOTAL:
                    _reject(R_ARCHIVE)
                if info.flag_bits & 0x1 or _unsafe_zip_name(info.filename):
                    _reject(R_ARCHIVE)
                if info.compress_size > 0 and info.file_size / info.compress_size > _ZIP_MAX_RATIO:
                    _reject(R_ARCHIVE)
            if docx:
                _check_docx_parts(zf, infos)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, EOFError, ValueError):
        _reject(R_ARCHIVE)


def validate_upload(uploaded_file) -> ValidatedUpload:
    """Raise ValidationError({"file": [reason]}) unless the upload passes every check (generic reasons)."""
    original = clean_filename(getattr(uploaded_file, "name", "") or "")
    ext = _extension_of(original)
    declared = (getattr(uploaded_file, "content_type", "") or "").split(";")[0].strip().lower()
    if declared not in ALLOWED[ext][1]:
        _reject(R_TYPE)
    digest = hashlib.sha256()
    size = 0
    for chunk in uploaded_file.chunks(_CHUNK):
        size += len(chunk)
        if size > settings.SUBMISSION_UPLOAD_MAX_BYTES:
            _reject(R_SIZE)
        digest.update(chunk)
    if size == 0:
        _reject(R_CONTENT)
    fh = _file_obj(uploaded_file)
    if ext == "pdf":
        _check_pdf(fh, size)
    else:
        _check_zip(fh, size, docx=ext == "docx")
    return ValidatedUpload(ext=ext, content_type=ALLOWED[ext][0], size=size, sha256=digest.hexdigest(),
                           original_filename=original[:255])


# --------------------------------------------------------------------------- storage
def _root() -> Path:
    return Path(settings.SUBMISSION_UPLOAD_ROOT)


# Folders under the root. A file's folder is the second half of its scan verdict (the first is the database row):
#   files/       received, waiting for the scan (PENDING)
#   clean/       moved here ONLY by the scan worker after a CLEAN verdict; downloads are served from here alone
#   quarantine/  INFECTED, read-only, never served
#   orphans/     stored files that never got a row (moved aside by the maintenance command, kept as evidence)
#   tmp/         partial writes
# Setting scan_status = 'CLEAN' in the database (an SQL injection running as the student, whom RLS lets update the
# row) does not move the file, so the download still refuses it. Residual risk: code running in the web or worker
# container can move files too (same uid, same volume); docs/SPEC.md (known gaps).
_DIRS = ("files", "clean", "quarantine", "orphans", "tmp")


def _ensure_dirs() -> Path:
    root = _root()
    for sub in ("",) + _DIRS:
        (root / sub).mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


def store(validated: ValidatedUpload, uploaded_file) -> uuid.UUID:
    """Write the bytes to ROOT/files/<uuid4> (no extension, mode 0600). Returns the storage name."""
    root = _ensure_dirs()
    name = uuid.uuid4()
    part = root / "tmp" / f"{name}.part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            for chunk in uploaded_file.chunks(_CHUNK):
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        os.replace(part, root / "files" / str(name))
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return name


def _safe(root: Path, *parts: str) -> Path:
    resolved_root = root.resolve()
    path = resolved_root.joinpath(*parts).resolve()
    if not path.is_relative_to(resolved_root):  # defence in depth: storage_name is a UUID, never user text
        raise PermissionDenied()
    return path


def path_for(row: SubmissionFile) -> Path:
    """Where the file of ``row`` lives. CLEAN: clean/ only (the download never looks anywhere else). INFECTED:
    quarantine/. PENDING: files/, or clean/ when a promotion was moved but its database update rolled back (so the
    file can be scanned again)."""
    name = str(row.storage_name)
    if row.scan_status == ScanStatus.CLEAN:
        return _safe(_root(), "clean", name)
    if row.scan_status == ScanStatus.INFECTED:
        return _safe(_root(), "quarantine", name)
    pending = _safe(_root(), "files", name)
    promoted = _safe(_root(), "clean", name)
    return promoted if not pending.exists() and promoted.exists() else pending


def discard(storage_name) -> None:
    _safe(_root(), "files", str(storage_name)).unlink(missing_ok=True)


def _move_from_pending(row: SubmissionFile, folder: str) -> Path:
    """Move the file of a PENDING row from files/ (or a rolled-back clean/) into ``folder``. Raises
    FileNotFoundError when the file is in neither, so the caller's transaction rolls back and the row stays PENDING."""
    name = str(row.storage_name)
    target = _safe(_root(), folder, name)
    _ensure_dirs()
    for source in (_safe(_root(), "files", name), _safe(_root(), "clean", name)):
        if source != target and source.exists():
            os.replace(source, target)
            break
    if not target.exists():
        raise FileNotFoundError(f"stored file {row.pk} is missing")
    return target


def promote(row: SubmissionFile) -> None:
    """Scan worker only, after a CLEAN verdict and before the row is saved: move the file to clean/."""
    _move_from_pending(row, "clean")


def quarantine(row: SubmissionFile) -> None:
    """Move the file to ROOT/quarantine and make it read-only. Never served again."""
    os.chmod(_move_from_pending(row, "quarantine"), 0o400)


# --------------------------------------------------------------------------- submission rules
def submit_file(*, user, assignment, uploaded_file, request=None) -> SubmissionFile:
    now = timezone.now()
    offering = assignment.offering
    enrolment = Enrolment.objects.filter(
        user=user, offering=offering, status=EnrolmentStatus.ACTIVE, role_in_course=RoleInCourse.STUDENT
    ).first()
    if enrolment is None:
        raise PermissionDenied()
    if offering.status != OfferingStatus.OPEN:
        raise Conflict("This course offering is not open for submissions.")
    if Grade.objects.filter(enrolment=enrolment, assessment_type=AssessmentType.ASSIGNMENT,
                            assessment_id=assignment.pk).exists():
        raise Conflict("This assignment has been graded; the submission is locked.")
    _check_quota(user, assignment, now)

    validated = validate_upload(uploaded_file)
    storage_name = store(validated, uploaded_file)
    try:
        with transaction.atomic():
            Enrolment.objects.select_for_update().filter(pk=enrolment.pk).first()  # serialises one student's uploads
            _check_quota(user, assignment, now)
            row = SubmissionFile.objects.create(
                assignment=assignment, student=user, original_filename=validated.original_filename,
                extension=validated.ext, content_type=validated.content_type, size_bytes=validated.size,
                sha256=validated.sha256, storage_name=storage_name, received_at=now,
                is_late=now > assignment.due_at,
            )
    except IntegrityError:
        discard(storage_name)
        raise Conflict("The upload could not be recorded; retry.") from None
    except BaseException:
        discard(storage_name)
        raise
    _enqueue_scan(row)
    record("submission_file.upload", request=request, object_type="submission_file", object_id=row.pk)
    return row


def _check_quota(user, assignment, now) -> None:
    existing = SubmissionFile.objects.filter(assignment=assignment, student=user).count()
    if existing >= settings.SUBMISSION_UPLOADS_PER_ASSIGNMENT:
        raise Conflict("The upload limit for this assignment has been reached.")
    if existing and now > assignment.due_at:
        raise Conflict("The deadline has passed; only a first late upload is accepted.")


def _enqueue_scan(row: SubmissionFile) -> None:
    from apps.assessment.tasks import scan_submission_file

    file_id, student_id = str(row.pk), str(row.student_id)

    def _send():
        try:
            scan_submission_file.delay(file_id, student_id)
        except Exception:  # broker down: the file stays PENDING and the periodic rescan picks it up
            logger.error("scan enqueue failed", extra={"event": "upload.scan_enqueue_failed", "file_id": file_id})

    transaction.on_commit(_send)


# --------------------------------------------------------------------------- maintenance
def _known_storage_names(names: list[uuid.UUID]) -> set[uuid.UUID]:
    """Which of ``names`` have a submission_files row. On Postgres this goes through a SECURITY DEFINER function:
    RLS hides every row from a session that has no user, which would make every file look orphaned."""
    if not names:
        return set()
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:  # nosemgrep -- SECURITY DEFINER lookup, fixed SQL
            cursor.execute("SELECT known_submission_file_storage(%s::uuid[])",  # nosemgrep -- fixed SQL, bound parameter
                           [[str(n) for n in names]])
            return {uuid.UUID(str(r[0])) for r in cursor.fetchall()}
    return set(SubmissionFile.objects.filter(storage_name__in=names).values_list("storage_name", flat=True))


def cleanup_orphans(max_age_seconds: int = 3600) -> dict[str, list[str]]:
    """Maintenance (operator command only, never automatic), for files older than ``max_age_seconds``:

    * a stored file in files/ with no row (a crash between store() and the insert) is MOVED to orphans/ and made
      read-only, never deleted: after restoring an older database backup, "no row" can mean "row not restored yet";
    * a stale ``tmp/*.part`` (an interrupted write, never a complete file) is deleted.

    clean/ and quarantine/ are never touched. Returns ``{"moved": [...], "removed_parts": [...]}`` (ids and part
    names only) and logs each one."""
    root = _root()
    cutoff = time.time() - max_age_seconds
    removed_parts: list[str] = []
    moved: list[str] = []
    stale_parts = [p for p in (root / "tmp").glob("*.part") if p.is_file() and p.stat().st_mtime < cutoff] \
        if (root / "tmp").is_dir() else []
    for part in stale_parts:
        part.unlink(missing_ok=True)
        removed_parts.append(part.name)
        logger.warning("partial upload removed", extra={"event": "upload.partial_removed", "file_id": part.stem})
    files_dir = root / "files"
    candidates: dict[uuid.UUID, Path] = {}
    if files_dir.is_dir():
        for path in files_dir.iterdir():
            if not path.is_file() or path.stat().st_mtime >= cutoff:
                continue
            try:
                candidates[uuid.UUID(path.name)] = path
            except ValueError:
                continue  # not one of ours: leave it alone
    known = _known_storage_names(list(candidates))
    orphans = [(name, path) for name, path in candidates.items() if name not in known]
    if orphans:
        _ensure_dirs()
    for name, path in orphans:
        target = _safe(root, "orphans", str(name))
        os.replace(path, target)
        os.chmod(target, 0o400)
        moved.append(str(name))
        logger.warning("orphan upload moved aside", extra={"event": "upload.orphan_moved", "file_id": str(name)})
    return {"moved": moved, "removed_parts": removed_parts}
