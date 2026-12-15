"""Trusted-proxy client IP resolution.

A direct client cannot supply its own address. X-Forwarded-For is read only when
the immediate peer is a configured proxy, and only by walking a fixed number of
hops from the right. A client-supplied prefix is ignored.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


@dataclass
class ClientIP:
    address: str
    peer: str
    trusted_proxy: bool
    spoof_attempt: bool
    mismatch: bool
    notes: list[str] = field(default_factory=list)


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def _split_forwarded(header: str | None) -> list[str]:
    if not header:
        return []
    values: list[str] = []
    for part in header.split(","):
        item = part.strip()
        if not item:
            continue
        # "ip:port" for IPv4 only. Bracketed IPv6 is left as-is for the parser.
        if item.count(":") == 1 and "." in item:
            item = item.split(":", 1)[0]
        parsed = _parse_ip(item)
        if parsed is not None:
            values.append(str(parsed))
    return values


def _in_cidrs(address: str, cidrs: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if ip in network:
            return True
    return False


def resolve_client_ip(
    peer: str,
    forwarded_for: str | None = None,
    real_ip: str | None = None,
    trusted_cidrs: list[str] | None = None,
    trusted_hops: int = 1,
) -> ClientIP:
    """Return the client address and whether forwarding headers look forged."""
    cidrs = list(trusted_cidrs or [])
    hops = max(0, trusted_hops)
    peer_ip = _parse_ip(peer)
    peer_text = str(peer_ip) if peer_ip is not None else peer.strip()
    chain = _split_forwarded(forwarded_for)
    real = _parse_ip(real_ip) if real_ip else None
    trusted = bool(peer_ip is not None and cidrs and _in_cidrs(peer_text, cidrs))
    notes: list[str] = []

    if not trusted:
        spoof = bool(chain or real is not None)
        if spoof:
            notes.append("ignored client-supplied forwarding headers from an untrusted peer")
        return ClientIP(
            address=peer_text,
            peer=peer_text,
            trusted_proxy=False,
            spoof_attempt=spoof,
            mismatch=False,
            notes=notes,
        )

    index = len(chain) - 1
    remaining = hops
    while index >= 0 and remaining > 0 and _in_cidrs(chain[index], cidrs):
        index -= 1
        remaining -= 1
    if index < 0:
        client = peer_text
        notes.append("forwarded chain contained only trusted proxies")
    else:
        client = chain[index]
        if index > 0:
            notes.append("ignored untrusted X-Forwarded-For prefix")

    mismatch = False
    if real is not None and str(real) != client:
        mismatch = True
        notes.append("X-Real-IP did not match the address derived from the trusted hop")

    return ClientIP(
        address=client,
        peer=peer_text,
        trusted_proxy=True,
        spoof_attempt=False,
        mismatch=mismatch,
        notes=notes,
    )
