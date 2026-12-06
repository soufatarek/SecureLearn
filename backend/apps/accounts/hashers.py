"""Password hasher with the SRS M01-05 cost parameters (D28)."""

from django.contrib.auth.hashers import Argon2PasswordHasher


class RecoveryCodeHasher(Argon2PasswordHasher):
    """Lighter Argon2id profile for MFA recovery codes (D37): 80-bit random look-up secrets, m=19 MiB, t=2, p=1.
    Used directly (encode/verify); deliberately NOT in PASSWORD_HASHERS."""

    time_cost = 2
    memory_cost = 19456  # KiB = 19 MiB
    parallelism = 1


class SecureLearnArgon2PasswordHasher(Argon2PasswordHasher):
    """Argon2id, SRS M01-05: >= 64 MiB, >= 3 passes. algorithm stays "argon2" so existing hashes verify
    and are re-encoded on the next successful check (Django must_update)."""

    time_cost = 3
    memory_cost = 65536  # KiB = 64 MiB
    parallelism = 4
