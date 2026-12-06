"""Network helpers shared by the attempt limiter and (later) device binding."""

from __future__ import annotations

import ipaddress


def network_prefix(ip: str | None, *, ipv4_prefix: int = 32, ipv6_prefix: int = 64) -> str | None:
    """Canonical network of ``ip``: IPv4 (also IPv4-mapped IPv6) at ``ipv4_prefix`` bits, IPv6 at
    ``ipv6_prefix`` bits. None for a missing or unparseable address.

    The defaults keep IPv4 as-is and fold IPv6 to its /64, so one client cannot dodge a per-IP
    counter by rotating addresses inside its own /64 (SLAAC privacy addresses)."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    prefix = ipv4_prefix if addr.version == 4 else ipv6_prefix
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False).network_address
               if prefix < addr.max_prefixlen else addr)
