"""AES-256-GCM column encryption with a Vault-ready KeyProvider interface.

Envelope (bytes stored in the BYTEA column)::

    version(1)=0x01 | kid_len(1) | kid(ascii) | nonce(12) | ciphertext || tag(16)

Associated data (AAD) binds each ciphertext to ``"<table>.<column>|<row pk>"`` so a
ciphertext copied to another row or column fails authentication. A fresh random
96-bit nonce is used per encryption. Key rotation: add a new kid, make it active,
re-encrypt with ``manage.py rotate_field_keys`` (WP7), then retire the old kid.
"""

from __future__ import annotations

import base64
import functools
import os
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.dispatch import receiver
from django.utils.module_loading import import_string

VERSION = 1
NONCE_BYTES = 12


class DecryptionError(Exception):
    """Ciphertext is malformed, tampered with, or the key is unknown. Message never contains data."""


class KeyProvider(Protocol):
    def active_key(self) -> tuple[str, bytes]: ...

    def get_key(self, kid: str) -> bytes: ...


class SettingsKeyProvider:
    """Keys from settings.FIELD_ENCRYPTION_KEYS ("kid:base64,kid2:base64"), sourced from a
    Docker secret / Vault Agent-rendered file via apps.core.secrets."""

    def __init__(self) -> None:
        raw = settings.FIELD_ENCRYPTION_KEYS
        if not raw:
            raise ImproperlyConfigured("FIELD_ENCRYPTION_KEYS is not configured")
        self._keys: dict[str, bytes] = {}
        for item in raw.split(","):
            kid, _, b64 = item.strip().partition(":")
            if not kid or not b64:
                raise ImproperlyConfigured("FIELD_ENCRYPTION_KEYS entries must be 'kid:base64key'")
            key = base64.b64decode(b64)
            if len(key) != 32:
                raise ImproperlyConfigured(f"Field encryption key {kid!r} must be 32 bytes (AES-256)")
            self._keys[kid] = key
        self._active = settings.FIELD_ENCRYPTION_ACTIVE_KEY or next(iter(self._keys))
        if self._active not in self._keys:
            raise ImproperlyConfigured("FIELD_ENCRYPTION_ACTIVE_KEY does not name a configured key")

    def active_key(self) -> tuple[str, bytes]:
        return self._active, self._keys[self._active]

    def get_key(self, kid: str) -> bytes:
        try:
            return self._keys[kid]
        except KeyError:
            raise DecryptionError("unknown key id") from None


@functools.lru_cache(maxsize=1)
def get_key_provider() -> KeyProvider:
    return import_string(settings.FIELD_ENCRYPTION_KEY_PROVIDER)()


@receiver(setting_changed)
def _reset_provider(setting, **kwargs):  # tests using override_settings
    if setting.startswith("FIELD_ENCRYPTION"):
        get_key_provider.cache_clear()


def encrypt(plaintext: str, aad: bytes) -> bytes:
    kid, key = get_key_provider().active_key()
    kid_bytes = kid.encode("ascii")
    nonce = os.urandom(NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return bytes([VERSION, len(kid_bytes)]) + kid_bytes + nonce + ct


def decrypt(blob: bytes, aad: bytes) -> str:
    blob = bytes(blob)
    try:
        if blob[0] != VERSION:
            raise DecryptionError("unsupported envelope version")
        kid_len = blob[1]
        kid = blob[2 : 2 + kid_len].decode("ascii")
        nonce_start = 2 + kid_len
        nonce = blob[nonce_start : nonce_start + NONCE_BYTES]
        ct = blob[nonce_start + NONCE_BYTES :]
        key = get_key_provider().get_key(kid)
        return AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8")
    except (IndexError, UnicodeDecodeError, InvalidTag, ValueError) as exc:
        raise DecryptionError("ciphertext failed authentication") from exc


def key_id_of(blob: bytes) -> str:
    blob = bytes(blob)
    return blob[2 : 2 + blob[1]].decode("ascii")


def generate_key_b64() -> str:
    return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
