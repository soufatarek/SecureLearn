"""Per-request context (request ID, user, IP) shared by logging and audit via contextvars."""

from __future__ import annotations

import contextvars
from dataclasses import dataclass


@dataclass(frozen=True)
class RequestContext:
    request_id: str | None = None
    user_id: str | None = None
    ip: str | None = None


_ctx: contextvars.ContextVar[RequestContext] = contextvars.ContextVar("sl_request_ctx", default=RequestContext())


def get_context() -> RequestContext:
    return _ctx.get()


def set_context(**changes) -> contextvars.Token:
    current = _ctx.get()
    return _ctx.set(RequestContext(**{**current.__dict__, **changes}))


def reset_context(token: contextvars.Token) -> None:
    _ctx.reset(token)
