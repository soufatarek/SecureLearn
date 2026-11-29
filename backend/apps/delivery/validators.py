"""URL validation for content items. Pure string/URL parsing: the server NEVER fetches these URLs
(rule R-NOFETCH); the allow-list only decides what the browser may embed or link to."""

from __future__ import annotations

from urllib.parse import urlsplit

from django.conf import settings
from rest_framework.exceptions import ValidationError

MAX_URL_LENGTH = 2048


def _parse(value: str):
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH:
        raise ValidationError("Enter a valid URL.")
    # No whitespace, control characters or backslashes (browsers treat "\" like "/", which is
    # the classic way to smuggle a different host past a string-based allow-list).
    if any(ord(c) <= 32 or ord(c) == 127 or c == "\\" for c in value):
        raise ValidationError("Enter a valid URL.")
    try:
        parts = urlsplit(value)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        raise ValidationError("Enter a valid URL.") from None
    if not parts.hostname or "@" in parts.netloc:  # no credentials in URLs
        raise ValidationError("Enter a valid URL.")
    return parts


def validate_link_url(value: str) -> str:
    """LINK items: http or https only (rejects javascript:, data:, file:, ftp:, ...)."""
    parts = _parse(value)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValidationError("Only http and https links are allowed.")
    return value


def validate_video_url(value: str) -> str:
    """VIDEO items: https and the exact host must be in settings.VIDEO_EMBED_ALLOWED_HOSTS."""
    parts = _parse(value)
    if parts.scheme.lower() != "https":
        raise ValidationError("Videos must use https.")
    if parts.port not in (None, 443):
        raise ValidationError("Video host is not allowed.")
    allowed = {h.lower() for h in settings.VIDEO_EMBED_ALLOWED_HOSTS}
    if (parts.hostname or "").lower() not in allowed:
        raise ValidationError("Video host is not allowed.")
    return value
