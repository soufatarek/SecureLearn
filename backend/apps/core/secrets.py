"""Secret loading with a Vault-ready provider interface.

No secret is ever hard-coded. Lookup order for a secret NAME:

1. ``/run/secrets/<name>`` (Docker secrets; lower-case file name), or the path in ``NAME_FILE``.
2. Environment variable ``NAME``.
3. A configured :class:`VaultSecretProvider` (stub; see docs/SPEC.md section "Secrets").

This module must not import Django models: it is imported from settings.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

DOCKER_SECRETS_DIR = Path(os.environ.get("DOCKER_SECRETS_DIR", "/run/secrets"))


class SecretProvider(Protocol):
    def get(self, name: str) -> str | None: ...


class FileSecretProvider:
    """Reads Docker secrets (``/run/secrets/<name>``) or ``<NAME>_FILE`` paths."""

    def get(self, name: str) -> str | None:
        explicit = os.environ.get(f"{name}_FILE")
        candidates = [Path(explicit)] if explicit else []
        candidates.append(DOCKER_SECRETS_DIR / name.lower())
        for path in candidates:
            try:
                if path.is_file():
                    return path.read_text(encoding="utf-8").strip()
            except OSError:
                continue
        return None


class EnvSecretProvider:
    def get(self, name: str) -> str | None:
        value = os.environ.get(name)
        return value if value not in (None, "") else None


class VaultSecretProvider:
    """Placeholder for HashiCorp Vault (KV v2) integration.

    Production wiring: a Vault Agent sidecar renders secrets to files under
    ``/run/secrets`` (so :class:`FileSecretProvider` already covers it), or this
    class is implemented with ``hvac`` using AppRole auth. Enabled only when
    ``VAULT_ADDR`` is set; until implemented it refuses to guess.
    """

    def __init__(self, addr: str):
        self.addr = addr

    def get(self, name: str) -> str | None:  # pragma: no cover - stub
        raise NotImplementedError(
            "Direct Vault reads are not implemented; use Vault Agent to render "
            "secrets into /run/secrets (see docs/SPEC.md)."
        )


def _providers() -> list[SecretProvider]:
    providers: list[SecretProvider] = [FileSecretProvider(), EnvSecretProvider()]
    vault_addr = os.environ.get("VAULT_ADDR")
    if vault_addr and os.environ.get("VAULT_DIRECT_READS") == "1":
        providers.append(VaultSecretProvider(vault_addr))
    return providers


def get_secret(name: str, default: str | None = None, *, required: bool = False) -> str | None:
    for provider in _providers():
        value = provider.get(name)
        if value is not None:
            return value
    if required and default is None:
        # Import lazily so this module stays importable without Django configured.
        from django.core.exceptions import ImproperlyConfigured

        raise ImproperlyConfigured(f"Required secret {name} is not configured")
    return default


def env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_list(name: str, default: str = "") -> list[str]:
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]
