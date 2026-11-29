"""Password validators beyond Django's built-ins (NIST SP 800-63B)."""

from __future__ import annotations

import hashlib
import logging
import urllib.error
import urllib.request

from django.conf import settings
from django.core.exceptions import ValidationError

logger = logging.getLogger("securelearn.security")

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"  # fixed URL: never user-supplied (SSRF-safe)


class MaximumLengthValidator:
    """Caps length to bound hashing cost (long passphrases are still allowed)."""

    def __init__(self, max_length: int = 256):
        self.max_length = max_length

    def validate(self, password, user=None):
        if len(password) > self.max_length:
            raise ValidationError(f"Password must be at most {self.max_length} characters.",
                                  code="password_too_long")

    def get_help_text(self):
        return f"Your password must be at most {self.max_length} characters."


class PwnedPasswordValidator:
    """Rejects passwords found in Have I Been Pwned using k-anonymity (only 5 hash chars leave).

    Fail-open on network errors (logged as a security warning) so an HIBP outage does
    not block password changes; the other validators still apply.
    """

    def validate(self, password, user=None):
        if not getattr(settings, "HIBP_ENABLED", False):
            return
        # HIBP range API mandates SHA-1; only the 5-char prefix is sent (k-anonymity). Not used for storage or integrity.
        digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
        prefix, suffix = digest[:5], digest[5:]
        request = urllib.request.Request(
            HIBP_RANGE_URL + prefix,
            headers={"Add-Padding": "true", "User-Agent": "SecureLearn-LMS-password-check"},
        )
        try:
            with urllib.request.urlopen(request, timeout=settings.HIBP_TIMEOUT_SECONDS) as response:  # nosemgrep -- fixed HIBP URL, never user input  # nosec B310
                body = response.read().decode("utf-8")
        except (urllib.error.URLError, TimeoutError, OSError):
            logger.warning("HIBP range check unavailable; password accepted without breach check",
                           extra={"event": "hibp.unavailable"})
            return
        for line in body.splitlines():
            candidate, _, count = line.partition(":")
            if candidate.strip() == suffix and count.strip() not in ("", "0"):
                raise ValidationError("This password has appeared in a data breach. Choose a different one.",
                                      code="password_pwned")

    def get_help_text(self):
        return "Your password must not appear in known data breaches."
