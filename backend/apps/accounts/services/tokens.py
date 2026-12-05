"""Short-lived EdDSA access tokens (D32, SRS M06-03/04/06).

The token carries identity and binding only (``sub``, ``sid``, ``jti``): no e-mail, name, roles or
permissions, because authorisation is decided server-side on every request. It is only honoured
together with the matching live Django session (see core.authentication). The private key is read
from the secret store (never logged); ``kid`` is its RFC 7638 thumbprint, never configured.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone as dt_timezone
from functools import lru_cache

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from django.conf import settings
from django.core.cache import cache

MAX_TOKEN_LENGTH = 4096
_JTI_RE = re.compile(r"^[0-9a-f]{32}$")
_HEADER_KEYS = {"alg", "typ", "kid"}
_REQUIRED_CLAIMS = ["iss", "aud", "sub", "sid", "jti", "iat", "nbf", "exp"]


class TokenError(Exception):
    """Base class; the authentication class maps these to 401 codes."""


class TokenInvalid(TokenError):
    pass


class TokenExpired(TokenError):
    pass


@dataclass(frozen=True)
class IssuedToken:
    token: str
    jti: str
    expires_at: datetime
    expires_in: int


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def kid_for(public_key: Ed25519PublicKey) -> str:
    """RFC 7638 JWK thumbprint, base64url without padding."""
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": _b64url(_raw_public(public_key))}
    digest = hashlib.sha256(json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode("ascii")).digest()
    return _b64url(digest)


@lru_cache(maxsize=4)
def _load_signing(pem: str) -> tuple[str, Ed25519PrivateKey]:
    key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("JWT_SIGNING_KEY must be an Ed25519 private key")
    return kid_for(key.public_key()), key


def signing_key() -> tuple[str, Ed25519PrivateKey]:
    return _load_signing(settings.JWT_SIGNING_KEY)


@lru_cache(maxsize=4)
def _load_verification(pem: str, previous: str) -> dict[str, Ed25519PublicKey]:
    kid, private = _load_signing(pem)
    keys = {kid: private.public_key()}
    for block in re.findall(r"-----BEGIN PUBLIC KEY-----.+?-----END PUBLIC KEY-----", previous or "", re.S):
        public = serialization.load_pem_public_key(block.encode("ascii"))
        if isinstance(public, Ed25519PublicKey):
            keys.setdefault(kid_for(public), public)
    return keys


def verification_keys() -> dict[str, Ed25519PublicKey]:
    return _load_verification(settings.JWT_SIGNING_KEY, settings.JWT_PREVIOUS_PUBLIC_KEYS or "")


def issue_access_token(*, user, session_row, now: datetime | None = None) -> IssuedToken:
    from django.utils import timezone

    now = now or timezone.now()
    kid, private = signing_key()
    iat = int(now.timestamp())
    exp = min(iat + settings.JWT_ACCESS_TTL_SECONDS, int(session_row.expires_at.timestamp()))
    jti = uuid.uuid4().hex
    claims = {
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "sub": str(user.pk),
        "sid": str(session_row.pk),
        "jti": jti,
        "iat": iat,
        "nbf": iat,
        "exp": exp,
    }
    token = jwt.encode(claims, private, algorithm="EdDSA", headers={"typ": "at+jwt", "kid": kid})
    return IssuedToken(token=token, jti=jti, expires_at=datetime.fromtimestamp(exp, tz=dt_timezone.utc),
                       expires_in=max(0, exp - iat))


def decode_access_token(token: str) -> dict:
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
        raise TokenInvalid()
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise TokenInvalid() from None
    # Exactly alg/typ/kid: this also rejects jku, jwk, x5u, x5c and crit before any key is used.
    if not isinstance(header, dict) or set(header) != _HEADER_KEYS:
        raise TokenInvalid()
    if header["alg"] != "EdDSA" or header["typ"] != "at+jwt" or not isinstance(header["kid"], str):
        raise TokenInvalid()
    key = verification_keys().get(header["kid"])
    if key is None:
        raise TokenInvalid()
    try:
        claims = jwt.decode(
            token, key, algorithms=["EdDSA"], audience=settings.JWT_AUDIENCE, issuer=settings.JWT_ISSUER,
            leeway=settings.JWT_LEEWAY_SECONDS, options={"require": _REQUIRED_CLAIMS},
        )
    except jwt.ExpiredSignatureError:
        raise TokenExpired() from None
    except jwt.PyJWTError:
        raise TokenInvalid() from None
    jti = claims.get("jti")
    if not isinstance(jti, str) or not _JTI_RE.match(jti):
        raise TokenInvalid()
    for name in ("sub", "sid"):
        try:
            uuid.UUID(str(claims[name]))
        except (ValueError, AttributeError, TypeError):
            raise TokenInvalid() from None
        if not isinstance(claims[name], str):
            raise TokenInvalid()
    return claims


def _deny_key(jti: str) -> str:
    return f"jwt_deny:{jti}"


def deny_jti(jti: str, expires_at: datetime) -> None:
    """Deny-list ``jti`` until the token could no longer be accepted (expiry plus leeway)."""
    remaining = math.ceil(expires_at.timestamp() - time.time())
    cache.set(_deny_key(jti), 1, timeout=max(1, remaining + settings.JWT_LEEWAY_SECONDS))


def deny_many(items) -> None:
    """Deny-list several (jti, expires_at) pairs with one cache round trip. The shared TTL is the longest
    one needed (a deny entry that outlives its token is harmless). Never raises: the session registry
    check still refuses the tokens if the cache is down, so a failure is logged, not propagated."""
    items = list(items)
    if not items:
        return
    now = time.time()
    remaining = max(math.ceil(expires_at.timestamp() - now) for _, expires_at in items)
    timeout = max(1, remaining + settings.JWT_LEEWAY_SECONDS)
    try:
        cache.set_many({_deny_key(jti): 1 for jti, _ in items}, timeout=timeout)
    except Exception:  # noqa: BLE001 - revocation must not turn into a 500
        logging.getLogger("securelearn.security").error("jwt deny-list write failed", exc_info=True)


def jti_denied(jti: str) -> bool:
    return cache.get(_deny_key(jti)) is not None
