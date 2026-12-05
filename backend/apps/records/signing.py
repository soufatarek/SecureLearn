"""Ed25519-signed transcripts (D36, SRS M04-02).

A dedicated key (``TRANSCRIPT_SIGNING_KEY``, never the JWT key) signs the canonical JSON of a transcript. The
issued payload, its SHA-256 and the signature are stored in ``issued_transcripts``; anyone holding the PDF
(whose QR code carries the transcript id and the hash) can ask the public verify endpoint whether it is genuine.
The private key is read from the secret store and never logged.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import uuid
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from django.conf import settings
from django.utils import timezone

from apps.accounts.services.tokens import kid_for

from .models import IssuedTranscript

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class SigningKeyMissing(RuntimeError):
    """This process has no transcript signing key (the worker deliberately has none)."""


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@lru_cache(maxsize=4)
def _load(pem: str) -> tuple[str, Ed25519PrivateKey]:
    key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("TRANSCRIPT_SIGNING_KEY must be an Ed25519 private key")
    return kid_for(key.public_key()), key


def signing_key() -> tuple[str, Ed25519PrivateKey]:
    if not settings.TRANSCRIPT_SIGNING_KEY:
        raise SigningKeyMissing("TRANSCRIPT_SIGNING_KEY is not configured in this process")
    return _load(settings.TRANSCRIPT_SIGNING_KEY)


@lru_cache(maxsize=4)
def _load_verification(pem: str, previous: str) -> dict[str, Ed25519PublicKey]:
    """kid -> public key for the current key and every retired one (rotation, M2). Retired keys only verify."""
    keys: dict[str, Ed25519PublicKey] = {}
    if pem:
        kid, private = _load(pem)
        keys[kid] = private.public_key()
    for block in re.findall(r"-----BEGIN PUBLIC KEY-----.+?-----END PUBLIC KEY-----", previous or "", re.S):
        public = serialization.load_pem_public_key(block.encode("ascii"))
        if isinstance(public, Ed25519PublicKey):
            keys.setdefault(kid_for(public), public)
    return keys


def verification_keys() -> dict[str, Ed25519PublicKey]:
    return _load_verification(settings.TRANSCRIPT_SIGNING_KEY or "", settings.TRANSCRIPT_PREVIOUS_PUBLIC_KEYS or "")


def public_jwks() -> list[dict]:
    """Every transcript PUBLIC key that still verifies (current first) as JWKs. Never the JWT key."""
    current = _load(settings.TRANSCRIPT_SIGNING_KEY)[0] if settings.TRANSCRIPT_SIGNING_KEY else None
    out = []
    for kid, public in sorted(verification_keys().items(), key=lambda kv: kv[0] != current):
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        out.append({"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw), "kid": kid, "alg": "EdDSA", "use": "sig"})
    return out


def _public_key_for(kid: str) -> Ed25519PublicKey | None:
    return verification_keys().get(kid or "")


def issue(subject, transcript: dict) -> IssuedTranscript:
    """Sign ``transcript`` (the dict ``records.services.build_transcript`` returns) for ``subject``."""
    kid, key = signing_key()
    now = timezone.now()
    transcript_id = uuid.uuid4()
    payload = {
        "v": 1,
        "type": "securelearn.transcript",
        "transcript_id": str(transcript_id),
        "issuer": settings.JWT_ISSUER,
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "student": {"id": str(subject.pk), "full_name": subject.full_name},
        "pass_mark": str(transcript["pass_mark"]),
        "rows": [
            {"term": r["term"], "course_code": r["course_code"], "course_title": r["course_title"],
             "credits": r["credits"], "score": r["score"], "passed": r["passed"]}
            for r in transcript["rows"]
        ],
        "credits_passed": transcript["credits_passed"],
    }
    body = canonical(payload)
    return IssuedTranscript.objects.create(
        id=transcript_id, student=subject, payload=body.decode("utf-8"), sha256=hashlib.sha256(body).hexdigest(),
        signature=_b64url(key.sign(body)), kid=kid, issued_at=now.replace(microsecond=0))


def verify(row: IssuedTranscript) -> bool:
    """True when the stored payload still hashes to ``row.sha256`` and the signature checks out."""
    body = row.payload.encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    if not hmac.compare_digest(digest, row.sha256 or ""):
        return False
    public = _public_key_for(row.kid)
    if public is None:
        return False
    try:
        public.verify(_unb64url(row.signature), body)
    except (InvalidSignature, binascii.Error, ValueError):
        return False
    return True


def valid_sha256(value: str) -> bool:
    return bool(_SHA256_RE.fullmatch(value or ""))
