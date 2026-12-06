"""Device binding (D33, SRS M06-05): invalidation on drift.

The binding is an HMAC over the browser/OS family (versions ignored, so auto-updates are not drift)
and the client network prefix (IPv4 /24, IPv6 /56, via apps.core.net.network_prefix). It is stored
on the session row and never leaves the server.
"""

from __future__ import annotations

import ipaddress
import re

from django.conf import settings
from django.utils.crypto import salted_hmac

from apps.core.net import network_prefix as _network_prefix

_BROWSERS = [
    (re.compile(r"Edg(e|A|iOS)?/"), "edge"),
    (re.compile(r"OPR/|Opera"), "opera"),
    (re.compile(r"Firefox/|FxiOS"), "firefox"),
    (re.compile(r"Chrome/|CriOS"), "chrome"),
    (re.compile(r"Safari/"), "safari"),
]
_SYSTEMS = [
    (re.compile(r"Windows NT"), "windows"),
    (re.compile(r"iPhone|iPad|iPod"), "ios"),
    (re.compile(r"Mac OS X"), "macos"),
    (re.compile(r"Android"), "android"),
    (re.compile(r"CrOS"), "chromeos"),
    (re.compile(r"Linux"), "linux"),
]


def ua_family(ua: str) -> str:
    ua = (ua or "")[:512]
    browser = next((name for pattern, name in _BROWSERS if pattern.search(ua)), "other")
    system = next((name for pattern, name in _SYSTEMS if pattern.search(ua)), "other")
    return f"{browser}/{system}"


def network_prefix(ip: str | None) -> str:
    prefix = _network_prefix(ip, ipv4_prefix=settings.DEVICE_BINDING_IPV4_PREFIX,
                             ipv6_prefix=settings.DEVICE_BINDING_IPV6_PREFIX)
    return prefix or "unknown"


def request_ua_family(request) -> str:
    return ua_family(request.META.get("HTTP_USER_AGENT", ""))


def _hash(ua: str, ip: str | None) -> str:
    return salted_hmac("securelearn.device-binding.v1", f"{ua}|{network_prefix(ip)}", algorithm="sha256").hexdigest()


def device_hash_for(ua: str, ip: str | None) -> str:
    """The binding for a raw User-Agent string and client address (used by the load-test session minter)."""
    return _hash(ua_family(ua), ip)


def device_hash(request) -> str:
    return device_hash_for(request.META.get("HTTP_USER_AGENT", ""), getattr(request, "client_ip", None))


def ip_family(ip: str | None) -> int | None:
    """4 or 6 (IPv4-mapped IPv6 counts as 4), None when missing or unparseable."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return 4
    return addr.version


def family_switch_only(request, stored_hash: str, stored_ip: str | None) -> bool:
    """True when the binding changed ONLY because the client moved between IPv4 and IPv6: the browser
    family is unchanged (the stored hash still matches with the old network and the new UA) and the
    address family differs. Prefixes are only ever compared within one family (D33)."""
    old_family, new_family = ip_family(stored_ip), ip_family(getattr(request, "client_ip", None))
    if old_family is None or new_family is None or old_family == new_family:
        return False
    return _hash(request_ua_family(request), stored_ip) == stored_hash
