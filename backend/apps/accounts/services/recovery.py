"""MFA recovery codes (D37, SRS M01-06).

10 codes of 80 random bits, shown once as ``XXXX-XXXX-XXXX-XXXX`` (Crockford base32), stored only as
Argon2id hashes (lighter profile, apps.accounts.hashers.RecoveryCodeHasher), single use. Neither the raw
codes nor their hashes are ever logged or audited.
"""

from __future__ import annotations

import secrets

from django.db import transaction
from django.db.models import Min
from django.utils import timezone

from apps.accounts.hashers import RecoveryCodeHasher
from apps.accounts.models import MfaRecoveryCode, User

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # Crockford base32 (no I, L, O, U)
CODE_COUNT = 10
CODE_LENGTH = 16
_FOLD = str.maketrans({"I": "1", "L": "1", "O": "0"})
_SEPARATORS = str.maketrans("", "", " -")


def _encode(raw: bytes) -> str:
    """80 bits -> 16 base32 characters (5 bits each)."""
    value = int.from_bytes(raw, "big")
    return "".join(ALPHABET[(value >> shift) & 31] for shift in range(75, -1, -5))


def _display(code: str) -> str:
    return "-".join(code[i:i + 4] for i in range(0, CODE_LENGTH, 4))


def normalise(raw) -> str | None:
    """Canonical 16-character form of user input, or None when it cannot be a code."""
    if not isinstance(raw, str) or len(raw) > 64:
        return None
    code = raw.upper().translate(_SEPARATORS).translate(_FOLD)
    if len(code) != CODE_LENGTH or any(c not in ALPHABET for c in code):
        return None
    return code


@transaction.atomic
def generate(user: User) -> list[str]:
    """Replace all of the user's codes with 10 new ones; returns the raw codes (the only time they exist)."""
    hasher = RecoveryCodeHasher()
    MfaRecoveryCode.objects.filter(user=user).delete()
    codes = [_encode(secrets.token_bytes(10)) for _ in range(CODE_COUNT)]
    MfaRecoveryCode.objects.bulk_create(
        [MfaRecoveryCode(user=user, code_hash=hasher.encode(code, hasher.salt())) for code in codes])
    return [_display(code) for code in codes]


def consume(user: User, raw) -> bool:
    """True when ``raw`` is one of the user's unused codes (now burnt). The row lock makes it single use."""
    code = normalise(raw)
    if code is None:
        return False
    hasher = RecoveryCodeHasher()
    with transaction.atomic():
        rows = list(MfaRecoveryCode.objects.select_for_update().filter(user=user, used_at__isnull=True)
                    .order_by("created_at", "id")[:CODE_COUNT])
        for row in rows:
            if hasher.verify(code, row.code_hash):
                row.used_at = timezone.now()
                row.save(update_fields=["used_at", "updated_at"])
                return True
    return False


def remaining(user: User) -> int:
    return MfaRecoveryCode.objects.filter(user=user, used_at__isnull=True).count()


def generated_at(user: User):
    """When the current set was generated (all 10 rows are created together), or None."""
    return MfaRecoveryCode.objects.filter(user=user).aggregate(at=Min("created_at"))["at"]


def delete_all(user: User) -> None:
    MfaRecoveryCode.objects.filter(user=user).delete()
