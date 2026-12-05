"""Password hasher with the SRS M01-05 cost parameters (D28)."""

from django.contrib.auth.hashers import Argon2PasswordHasher


class SecureLearnArgon2PasswordHasher(Argon2PasswordHasher):
    """Argon2id, SRS M01-05: >= 64 MiB, >= 3 passes. algorithm stays "argon2" so existing hashes verify
    and are re-encoded on the next successful check (Django must_update)."""

    time_cost = 3
    memory_cost = 65536  # KiB = 64 MiB
    parallelism = 4
