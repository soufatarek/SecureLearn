"""JSONL transcript writer with redaction (WP6).

Every request/response pair is written as one JSON line. Before anything reaches the disk, every registered secret
(access token, cookie value, password, TOTP code, CSRF token, refresh token) is replaced by ``[redacted:sha256[:12]]``,
JWT-shaped strings are replaced the same way, and the headers/JSON keys that carry credentials are redacted by name.
The twelve hex digits let a reader see that two redacted values are equal without learning either.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path

SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrftoken"}
SENSITIVE_KEYS = {"access_token", "refresh_token", "password", "new_password", "old_password", "current_password",
                  "csrftoken", "turnstile_token", "secret", "token"}
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
_COOKIE_VALUE_RE = re.compile(r"((?:__Host-)?[A-Za-z0-9_.-]+)=([^;,\s]+)")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def mask(value: str) -> str:
    return f"[redacted:{digest(value)}]"


class Evidence:
    def __init__(self, directory: str | os.PathLike):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._secrets: set[str] = set()
        self._lock = threading.Lock()
        self.transcript = self.dir / "http-transcript.jsonl"

    # ------------------------------------------------------------------ redaction
    def register(self, *values: str | None) -> None:
        with self._lock:
            for value in values:
                if value and len(value) >= 4:
                    self._secrets.add(value)

    def scrub_text(self, text: str) -> str:
        with self._lock:
            secrets = sorted(self._secrets, key=len, reverse=True)
        for secret in secrets:
            text = text.replace(secret, mask(secret))
        return _JWT_RE.sub(lambda m: mask(m.group(0)), text)

    def _scrub_json(self, node, key: str | None = None):
        if isinstance(node, dict):
            return {k: self._scrub_json(v, str(k).lower()) for k, v in node.items()}
        if isinstance(node, list):
            return [self._scrub_json(v, key) for v in node]
        if isinstance(node, str):
            if key in SENSITIVE_KEYS and node:
                return mask(node)
            return self.scrub_text(node)
        return node

    def _scrub_headers(self, headers: dict) -> dict:
        out = {}
        for name, value in headers.items():
            value = str(value)
            if name.lower() in ("cookie", "set-cookie"):
                # keep names and attributes, hide every value (register first so later stray copies are caught)
                value = _COOKIE_VALUE_RE.sub(
                    lambda m: m.group(0) if m.group(1).lower() in (
                        "path", "samesite", "max-age", "expires", "domain") else f"{m.group(1)}={mask(m.group(2))}",
                    value)
            elif name.lower() in SENSITIVE_HEADERS:
                value = mask(value)
            out[name] = self.scrub_text(value)
        return out

    # ------------------------------------------------------------------ output
    def record(self, *, test: str, label: str, request: dict, response: dict) -> None:
        body = response.get("body")
        if isinstance(body, str):
            try:
                body = self._scrub_json(json.loads(body))
            except ValueError:
                body = self.scrub_text(body[:2000])
        line = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "test": test, "client": label,
            "request": {
                "method": request["method"], "url": request["url"],
                "headers": self._scrub_headers(request.get("headers", {})),
                "body": self._scrub_json(request["body"]) if isinstance(request.get("body"), (dict, list))
                else self.scrub_text(str(request.get("body") or ""))[:500],
            },
            "response": {
                "status": response["status"],
                "headers": self._scrub_headers(response.get("headers", {})),
                "body": body,
            },
        }
        text = self.scrub_text(json.dumps(line, ensure_ascii=False))
        with self._lock, self.transcript.open("a", encoding="utf-8") as fh:
            fh.write(text + "\n")

    def write_json(self, name: str, data) -> None:
        text = self.scrub_text(json.dumps(data, indent=2, ensure_ascii=False))
        (self.dir / name).write_text(text + "\n", encoding="utf-8")
