"""Antivirus scanning through clamd (INSTREAM). Fail closed (D34): anything that is not a definite verdict
raises ScannerUnavailable, and the file stays PENDING (never downloadable) until a later scan succeeds."""

from __future__ import annotations

import re
import socket
import struct
from pathlib import Path
from typing import Literal, NamedTuple

from django.conf import settings
from django.utils.module_loading import import_string

_CHUNK = 64 * 1024
_MAX_REPLY = 4096
_FOUND = re.compile(r"^stream: (.+) FOUND$")
_SIGNATURE_UNSAFE = re.compile(r"[^A-Za-z0-9._:-]")


class ScannerUnavailable(Exception):
    """No verdict could be obtained (not configured, unreachable, timeout, size limit, clamd error)."""


class ScanResult(NamedTuple):
    verdict: Literal["CLEAN", "INFECTED"]
    signature: str


def parse_reply(reply: bytes) -> ScanResult:
    text = reply.rstrip(b"\0\n").decode("ascii", "replace").strip()
    if text == "stream: OK":
        return ScanResult("CLEAN", "")
    found = _FOUND.match(text)
    if found:
        return ScanResult("INFECTED", _SIGNATURE_UNSAFE.sub("", found.group(1))[:200])
    # Includes "INSTREAM size limit exceeded. ERROR" and every other ERROR reply: no verdict.
    raise ScannerUnavailable("unexpected clamd reply")


class ClamdScanner:
    def scan_path(self, path) -> ScanResult:
        host = settings.CLAMAV_HOST
        if not host:
            raise ScannerUnavailable("CLAMAV_HOST is not configured")
        timeout = settings.CLAMAV_TIMEOUT_SECONDS
        try:
            with open(Path(path), "rb") as fh, socket.create_connection(
                (host, settings.CLAMAV_PORT), timeout=timeout
            ) as sock:
                sock.settimeout(timeout)
                sock.sendall(b"zINSTREAM\0")
                while chunk := fh.read(_CHUNK):
                    sock.sendall(struct.pack("!I", len(chunk)) + chunk)
                sock.sendall(struct.pack("!I", 0))
                reply = b""
                while not reply.endswith(b"\0") and len(reply) < _MAX_REPLY:
                    part = sock.recv(1024)
                    if not part:
                        break
                    reply += part
        except OSError as exc:  # includes socket.timeout, refused connections and a missing file
            raise ScannerUnavailable(type(exc).__name__) from None
        if not reply.endswith(b"\0"):
            raise ScannerUnavailable("incomplete clamd reply")
        return parse_reply(reply)


def get_scanner():
    return import_string(settings.AV_SCANNER)()
