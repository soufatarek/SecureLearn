"""Security-relevant model fields.

EncryptedTextField / EncryptedDateField / EncryptedJSONField
    Stored as BYTEA (AES-256-GCM envelope, see apps.core.crypto). Python code sees
    plaintext; the database only ever sees ciphertext. AAD binds the value to its
    table, column and row pk. Plaintext can only be written through ``Model.save()``
    / ``bulk_create`` (``QuerySet.update`` and ``bulk_update`` with plaintext raise
    TypeError: fail closed). Encrypted columns cannot be filtered or ordered on.

    Naming: the Python attribute drops the ``_enc`` suffix and ``db_column`` keeps the
    schema name, e.g. ``national_id = EncryptedTextField(db_column="national_id_enc")``.

SanitisedHTMLField
    TEXT column whose value is passed through apps.core.sanitiser on every write
    (save, bulk_create, update, bulk_update). The instance attribute is replaced
    with the sanitised value on save so API responses echo what was stored.
"""

from __future__ import annotations

import datetime
import json
from typing import Any

from django.db import models
from django.db.models.query_utils import DeferredAttribute

from . import crypto
from .sanitiser import PROFILE_BASIC, PROFILE_RICH, sanitise_html


class _Ciphertext(bytes):
    """Marker for raw ciphertext loaded from the DB and not yet decrypted."""


class _EncryptedDescriptor(DeferredAttribute):
    def __get__(self, instance, cls=None):
        if instance is None:
            return self
        value = super().__get__(instance, cls)
        if isinstance(value, _Ciphertext):
            plaintext = crypto.decrypt(value, self.field.aad_for(instance))
            value = self.field.from_plaintext(plaintext)
            instance.__dict__[self.field.attname] = value
        return value

    def __set__(self, instance, value):
        # Defining __set__ makes this a data descriptor, so attribute reads always pass
        # through __get__ (otherwise instance.__dict__ would shadow it and leak ciphertext).
        instance.__dict__[self.field.attname] = value


class EncryptedTextField(models.BinaryField):
    descriptor_class = _EncryptedDescriptor

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("null", True)
        kwargs.setdefault("blank", True)
        super().__init__(*args, **kwargs)

    # --- (de)serialisation hooks for subclasses ---------------------------------
    def to_plaintext(self, value: Any) -> str:
        return str(value)

    def from_plaintext(self, plaintext: str) -> Any:
        return plaintext

    # --- crypto ----------------------------------------------------------------------
    def aad_for(self, instance) -> bytes:
        if instance.pk is None:
            raise ValueError("Encrypted fields need the row primary key before encryption")
        return f"{self.model._meta.db_table}.{self.column}|{instance.pk}".encode()

    def from_db_value(self, value, expression, connection):
        if value is None:
            return None
        return _Ciphertext(bytes(value))

    def pre_save(self, model_instance, add):
        value = getattr(model_instance, self.attname)  # plaintext via descriptor
        if value is None or value == "":
            return None
        return crypto.encrypt(self.to_plaintext(value), self.aad_for(model_instance))

    def get_prep_value(self, value):
        if value is None:
            return None
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        raise TypeError(
            f"{self.name}: plaintext must be written via Model.save(), never via update()/bulk_update()"
        )

    def value_to_string(self, obj):
        raw = obj.__dict__.get(self.attname)
        if raw is None:
            return None
        if not isinstance(raw, (bytes, bytearray)):
            raise TypeError("Serialise encrypted fields only from freshly loaded instances")
        import base64

        return base64.b64encode(bytes(raw)).decode("ascii")


class EncryptedDateField(EncryptedTextField):
    def to_plaintext(self, value) -> str:
        if isinstance(value, str):
            value = datetime.date.fromisoformat(value)
        return value.isoformat()

    def from_plaintext(self, plaintext: str):
        return datetime.date.fromisoformat(plaintext)


class EncryptedJSONField(EncryptedTextField):
    def to_plaintext(self, value) -> str:
        return json.dumps(value, separators=(",", ":"), sort_keys=True)

    def from_plaintext(self, plaintext: str):
        return json.loads(plaintext)


class SanitisedHTMLField(models.TextField):
    def __init__(self, *args, profile: str = PROFILE_BASIC, **kwargs):
        if profile not in (PROFILE_BASIC, PROFILE_RICH):
            raise ValueError("unknown sanitiser profile")
        self.profile = profile
        super().__init__(*args, **kwargs)

    def deconstruct(self):
        name, path, args, kwargs = super().deconstruct()
        if self.profile != PROFILE_BASIC:
            kwargs["profile"] = self.profile
        return name, path, args, kwargs

    def pre_save(self, model_instance, add):
        value = getattr(model_instance, self.attname)
        clean = sanitise_html(value, self.profile) if value is not None else None
        setattr(model_instance, self.attname, clean)
        return clean

    def get_db_prep_save(self, value, connection):
        if isinstance(value, str):
            value = sanitise_html(value, self.profile)
        return super().get_db_prep_save(value, connection)
