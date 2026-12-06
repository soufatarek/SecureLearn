"""Query-parameter value helpers (D31). Invalid values are a 400, never silently ignored."""

from __future__ import annotations

from collections.abc import Iterable

from rest_framework.exceptions import ValidationError


def enum_param(request, name: str, choices: Iterable[str]) -> str | None:
    """Return the value of ``name`` if it is one of ``choices``; None when absent or empty."""
    value = request.query_params.get(name)
    if value is None or value == "":
        return None
    if value not in set(choices):
        raise ValidationError({name: ["Invalid value."]})
    return value
