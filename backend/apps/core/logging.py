"""JSON log formatting with request context and secret redaction.

Never logged: passwords, tokens, session IDs, CSRF tokens, MFA codes/secrets,
cookies, authorization headers, full national IDs. The RedactionFilter scrubs
(a) structured ``extra`` fields with sensitive key names and (b) ``key=value`` /
``"key": "value"`` patterns inside messages.
"""

from __future__ import annotations

import datetime
import json
import logging
import re

from .context import get_context

REDACTED = "[REDACTED]"
SENSITIVE_KEY_RE = re.compile(
    r"(pass(word)?|passwd|secret|token|session|csrf|cookie|authorization|otp|mfa_code|totp|"
    r"api[_-]?key|private[_-]?key|national[_-]?id|answer[_-]?key)",
    re.IGNORECASE,
)
_INLINE_RE = re.compile(
    r"(?P<key>[\"']?(?:pass(?:word)?|passwd|secret|token|sessionid|session_key|csrftoken|"
    r"authorization|otp|national_id|api_key)[\"']?\s*[:=]\s*)(?P<val>\"[^\"]*\"|'[^']*'|[^\s,;&}]+)",
    re.IGNORECASE,
)

_STANDARD_ATTRS = set(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}


def redact_text(text: str) -> str:
    return _INLINE_RE.sub(lambda m: m.group("key") + REDACTED, text)


def redact_value(key: str, value):
    if SENSITIVE_KEY_RE.search(key):
        return REDACTED
    if isinstance(value, dict):
        return {k: redact_value(str(k), v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(key, v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


class RequestContextFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        ctx = get_context()
        record.request_id = getattr(record, "request_id", None) or ctx.request_id
        record.user_id = getattr(record, "user_id", None) or ctx.user_id
        record.ip = getattr(record, "ip", None) or ctx.ip
        return True


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed %-args: keep the template only
            message = str(record.msg)
        record.msg = redact_text(message)
        record.args = None
        for key, value in list(vars(record).items()):
            if key not in _STANDARD_ATTRS and key not in {"request_id", "user_id", "ip"}:
                setattr(record, key, redact_value(key, value))
        return True


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.datetime.fromtimestamp(record.created, tz=datetime.UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": getattr(record, "request_id", None),
            "user_id": getattr(record, "user_id", None),
            "ip": getattr(record, "ip", None),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD_ATTRS and key not in payload:
                payload[key] = value
        if record.exc_info:
            payload["exc_type"] = record.exc_info[0].__name__ if record.exc_info[0] else None
            payload["exc"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)
