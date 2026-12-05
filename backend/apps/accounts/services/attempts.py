"""Attempt limiter with exponential backoff (SRS M08-02, D30 as amended).

Keys: the account (SHA-256 of the normalised e-mail), the IP+account pair, and the IP alone. The
IP-only key is threshold-only (no backoff) with a high limit so a shared NAT address is not locked
out by one attacker; the pair and account keys carry the SRS "5 failures, with backoff" rule.
Unknown e-mails are keyed exactly like known ones, so nothing can be enumerated. The limiter never
sleeps: it tells the caller how long to wait and the view answers 429 with ``Retry-After``.

Cache keys: ``att:{scope}:{kind}:{sha256(value)}:{n|first|last}``, all with the window as TTL.

``reserve`` is the atomic entry point: it counts the attempt first (cache.incr is atomic in Redis)
and decides from the returned count, so parallel guesses cannot all read "n=4" and slip through.
The caller then calls ``reset`` / ``release`` on success. ``register_failure`` / ``retry_after``
are the non-reserving variants (read, then count after the fact).
"""

from __future__ import annotations

import hashlib
import math
import time
from collections.abc import Iterable
from dataclasses import dataclass

from django.conf import settings
from django.core.cache import cache


@dataclass(frozen=True)
class AttemptKey:
    scope: str  # "login" | "refresh" | "reset" | "reset_confirm"
    kind: str  # "ip" | "account" | "ip_account"
    value: str  # network prefix, normalised e-mail or "prefix|e-mail"; hashed with SHA-256 for the cache key
    threshold: int  # failures allowed in the window
    backoff: bool = True  # False: threshold-only (the IP-only key)


def _base(key: AttemptKey) -> str:
    digest = hashlib.sha256((key.value or "").encode("utf-8")).hexdigest()
    return f"att:{key.scope}:{key.kind}:{digest}"


def _window() -> int:
    return settings.LOGIN_LOCKOUT_WINDOW_SECONDS


def _incr(name: str, window: int) -> int:
    cache.add(name, 0, window)
    try:
        return int(cache.incr(name))  # atomic in Redis, keeps the TTL
    except ValueError:  # expired between add and incr
        cache.set(name, 1, window)
        return 1


def _decr(name: str) -> None:
    try:
        cache.decr(name)
    except ValueError:
        pass


def _wait(key: AttemptKey, prior: int, now: float) -> int:
    """Seconds to wait given ``prior`` counted attempts, ignoring the attempt being decided."""
    base = _base(key)
    if prior >= key.threshold:
        first = float(cache.get(f"{base}:first") or now)
        return max(0, math.ceil(first + _window() - now)) or 1
    if key.backoff and prior >= 2:
        last = float(cache.get(f"{base}:last") or now)
        delay = min(settings.LOGIN_BACKOFF_BASE_SECONDS * 2 ** (prior - 1), settings.LOGIN_BACKOFF_MAX_SECONDS)
        return max(0, math.ceil(last + delay - now))
    return 0


def retry_after(keys: Iterable[AttemptKey]) -> int | None:
    """Read-only: seconds the caller must wait (maximum over all keys), or None."""
    now = time.time()
    wait = 0
    for key in keys:
        n = int(cache.get(f"{_base(key)}:n") or 0)
        if n:
            wait = max(wait, _wait(key, n, now))
    return wait or None


def reserve(keys: Iterable[AttemptKey]) -> int | None:
    """Atomically count one attempt on every key. Returns the seconds to wait when any key refuses
    it (the reservation is then undone), else None and the attempt stays counted as a failure until
    the caller calls ``reset`` / ``release`` on success."""
    keys = list(keys)
    now = time.time()
    window = _window()
    wait = 0
    for key in keys:
        base = _base(key)
        n = _incr(f"{base}:n", window)
        cache.add(f"{base}:first", now, window)
        wait = max(wait, _wait(key, n - 1, now))
    if wait:
        release(keys)
        return wait
    for key in keys:
        cache.set(f"{_base(key)}:last", now, window)
    return None


def release(keys: Iterable[AttemptKey]) -> None:
    """Undo one reservation without clearing the key (an attempt that turned out not to be a failure)."""
    for key in keys:
        _decr(f"{_base(key)}:n")


def register_failure(keys: Iterable[AttemptKey]) -> None:
    now = time.time()
    window = _window()
    for key in keys:
        base = _base(key)
        _incr(f"{base}:n", window)
        cache.add(f"{base}:first", now, window)
        cache.set(f"{base}:last", now, window)


def reset(keys: Iterable[AttemptKey]) -> None:
    for key in keys:
        base = _base(key)
        cache.delete_many([f"{base}:n", f"{base}:first", f"{base}:last"])
