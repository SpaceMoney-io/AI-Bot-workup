"""Block fetches to loopback, private networks, and cloud metadata addresses."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class SSRFError(Exception):
    pass


def _blocked(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def assert_public_http_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise SSRFError("only http and https URLs are allowed")
    host = parsed.hostname
    if not host:
        raise SSRFError("URL has no host")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _blocked(literal):
            raise SSRFError("refusing a non-public address")
        return
    try:
        infos = socket.getaddrinfo(host, parsed.port or 80, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFError("host did not resolve") from exc
    for info in infos:
        try:
            resolved = ipaddress.ip_address(info[4][0])
        except ValueError as exc:
            raise SSRFError("unresolved address") from exc
        if _blocked(resolved):
            raise SSRFError("host resolves to a non-public address")
