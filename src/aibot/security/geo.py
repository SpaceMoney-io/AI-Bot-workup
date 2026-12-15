"""Offline IP prefix labels for the security map. No remote geolocation lookup."""

from __future__ import annotations

import ipaddress
import json
from functools import lru_cache
from pathlib import Path
from typing import Any


def _data_path(name: str) -> Path:
    return Path(__file__).resolve().parents[1] / "data" / name


@lru_cache(maxsize=1)
def prefixes() -> list[dict[str, Any]]:
    path = _data_path("ip_prefixes.json")
    if not path.is_file():
        return []
    loaded = json.loads(path.read_text(encoding="utf-8"))
    return [item for item in loaded if isinstance(item, dict)]


@lru_cache(maxsize=1)
def centroids() -> dict[str, dict[str, float]]:
    path = _data_path("country_centroids.json")
    if not path.is_file():
        return {}
    loaded = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        return {}
    return {str(key): value for key, value in loaded.items() if isinstance(value, dict)}


def lookup_ip(ip: str) -> dict[str, Any] | None:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if address.is_private or address.is_loopback or address.is_reserved:
        return None
    best: dict[str, Any] | None = None
    best_len = -1
    for item in prefixes():
        try:
            network = ipaddress.ip_network(str(item.get("cidr", "")), strict=False)
        except ValueError:
            continue
        if address in network and network.prefixlen > best_len:
            best = item
            best_len = network.prefixlen
    if best is None:
        return None
    country = str(best.get("country", ""))
    center = centroids().get(country, {})
    return {
        "ip": ip,
        "country": country,
        "label": str(best.get("label", "")),
        "lat": float(center.get("lat", 0)),
        "lon": float(center.get("lon", 0)),
    }
