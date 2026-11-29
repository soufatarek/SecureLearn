"""Server-side HTML sanitisation (nh3, the Rust ammonia binding) for *_sanitised columns.

Two profiles:
- BASIC: announcements, forum posts, messages (inline formatting, lists, links, code).
- RICH: content pages and assignment answers (adds headings, tables, blockquote).

No images, iframes, styles, event handlers, or non-http(s)/mailto URLs survive.
Videos are stored as content_items.url (allow-listed host), never as HTML.
Sanitisation is idempotent, so applying it again on every write is safe.
"""

from __future__ import annotations

import nh3

_URL_SCHEMES = {"http", "https", "mailto"}

_BASIC_TAGS = {"p", "br", "strong", "b", "em", "i", "u", "s", "code", "pre", "ul", "ol", "li", "a", "blockquote"}
_RICH_TAGS = _BASIC_TAGS | {
    "h2", "h3", "h4", "hr", "table", "thead", "tbody", "tr", "th", "td", "sub", "sup", "span",
}

_ATTRIBUTES = {
    "a": {"href", "title"},
    "th": {"colspan", "rowspan", "scope"},
    "td": {"colspan", "rowspan"},
}

PROFILE_BASIC = "basic"
PROFILE_RICH = "rich"


def sanitise_html(value: str | None, profile: str = PROFILE_BASIC) -> str:
    if not value:
        return ""
    tags = _RICH_TAGS if profile == PROFILE_RICH else _BASIC_TAGS
    return nh3.clean(
        value,
        tags=tags,
        attributes=_ATTRIBUTES,
        url_schemes=_URL_SCHEMES,
        link_rel="noopener noreferrer nofollow",
        strip_comments=True,
    )


def to_plain_text(value: str | None) -> str:
    """Strip every tag (e.g. for titles or notification emails)."""
    if not value:
        return ""
    return nh3.clean(value, tags=set())
