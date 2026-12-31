"""Edge detector for bursts, swarms, auth storms, and anonymizer/datacenter sources.

Classification lists are local files. Nothing is downloaded.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aibot.audit import AuditLog
from aibot.db import Database

LOOPBACK = frozenset({"127.0.0.1", "::1"})


@dataclass
class Alert:
    event_type: str
    severity: str
    summary: str
    auto_block: bool


def _load_groups(path: Path) -> dict[str, list[str]]:
    if not path.is_file():
        return {"datacenter": [], "vpn": [], "tor": []}
    loaded = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        return {"datacenter": [], "vpn": [], "tor": []}
    groups: dict[str, list[str]] = {}
    for name in ("datacenter", "vpn", "tor"):
        raw = loaded.get(name, [])
        groups[name] = [str(item) for item in raw] if isinstance(raw, list) else []
    return groups


def _matches(ip: str, cidrs: list[str]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if address in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


class AnomalyDetector:
    def __init__(
        self, db: Database, audit: AuditLog, data_dir: Path, block_anonymizers: bool
    ) -> None:
        self.db = db
        self.audit = audit
        self.block_anonymizers = block_anonymizers
        self.burst_limit = 80
        self._hits: dict[str, list[datetime]] = {}
        self._paths: dict[str, list[tuple[datetime, str]]] = {}
        bundled = Path(__file__).resolve().parents[1] / "data" / "network_classes.json"
        self.groups = _load_groups(bundled)
        override = data_dir / "network_classes.json"
        if override.is_file():
            extra = _load_groups(override)
            for key, values in extra.items():
                self.groups.setdefault(key, []).extend(values)

    def classify(self, ip: str) -> str | None:
        if ip in LOOPBACK:
            return None
        for name in ("tor", "vpn", "datacenter"):
            if _matches(ip, self.groups.get(name, [])):
                return name
        return None

    def is_blocked(self, ip: str, now: datetime | None = None) -> bool:
        if ip in LOOPBACK:
            return False
        current = now or datetime.now(UTC)
        row = self.db.query_one("SELECT until_ts FROM blocks WHERE ip = ?", (ip,))
        if row is None:
            return False
        until = datetime.fromisoformat(str(row["until_ts"]))
        if until.tzinfo is None:
            until = until.replace(tzinfo=UTC)
        return until > current

    def block(self, ip: str, reason: str, minutes: int = 60, now: datetime | None = None) -> None:
        if ip in LOOPBACK:
            return
        current = now or datetime.now(UTC)
        until = (current + timedelta(minutes=minutes)).isoformat()
        self.db.execute("DELETE FROM blocks WHERE ip = ?", (ip,))
        self.db.execute(
            "INSERT INTO blocks (ip, reason, until_ts, created_at) VALUES (?, ?, ?, ?)",
            (ip, reason, until, current.isoformat()),
        )

    def unblock(self, ip: str) -> None:
        self.db.execute("DELETE FROM blocks WHERE ip = ?", (ip,))

    def observe(
        self,
        ip: str,
        path: str,
        user_agent: str,
        now: datetime | None = None,
    ) -> list[Alert]:
        current = now or datetime.now(UTC)
        alerts: list[Alert] = []
        hits = [stamp for stamp in self._hits.get(ip, []) if (current - stamp).total_seconds() < 10]
        hits.append(current)
        self._hits[ip] = hits
        if ip not in LOOPBACK and len(hits) >= self.burst_limit:
            alerts.append(
                Alert("burst", "high", f"Burst of {len(hits)} requests in 10s from {ip}", True)
            )

        path_hits = [
            item for item in self._paths.get(path, []) if (current - item[0]).total_seconds() < 20
        ]
        path_hits.append((current, ip))
        self._paths[path] = path_hits
        unique = {item[1] for item in path_hits}
        if len(unique) >= 20:
            alerts.append(
                Alert("swarm", "high", f"Swarm of {len(unique)} sources hitting {path}", True)
            )

        kind = self.classify(ip)
        if kind is not None:
            alerts.append(
                Alert(
                    kind,
                    "medium",
                    f"Source {ip} matches the local {kind} list",
                    self.block_anonymizers and ip not in LOOPBACK,
                )
            )

        if user_agent.strip() == "" and ip not in LOOPBACK:
            alerts.append(Alert("missing_ua", "low", f"Empty user agent from {ip}", False))
        return alerts

    def record_auth_failure(self, ip: str, max_failures: int, lockout_minutes: int) -> bool:
        now = datetime.now(UTC)
        self.db.execute(
            "INSERT INTO auth_failures (ip, ts) VALUES (?, ?)",
            (ip, now.isoformat()),
        )
        window = (now - timedelta(minutes=lockout_minutes)).isoformat()
        rows = self.db.query(
            "SELECT id FROM auth_failures WHERE ip = ? AND ts >= ?",
            (ip, window),
        )
        if len(rows) < max_failures:
            return False
        self.block(ip, "failed-auth storm", minutes=lockout_minutes, now=now)
        self.record_event(
            "auth_lockout",
            "high",
            ip,
            f"Locked {ip} after {len(rows)} failed authentications",
            {"failures": len(rows)},
        )
        return True

    def record_event(
        self,
        event_type: str,
        severity: str,
        source_ip: str,
        summary: str,
        detail: dict[str, Any] | None = None,
    ) -> int:
        from aibot.util import iso_now

        summary = self.audit.redactor.scrub(summary)
        cleaned = self.audit.redactor.scrub_obj(detail or {})
        detail = cleaned if isinstance(cleaned, dict) else {"detail": cleaned}
        audit_hash = self.audit.record(
            "security",
            event_type,
            source_ip,
            {"summary": summary, "detail": detail or {}},
        )
        encrypted = self.audit.cipher.encrypt(json.dumps(detail or {}, sort_keys=True))
        return self.db.execute(
            """
            INSERT INTO security_events
                (ts, event_type, severity, source_ip, summary, detail_enc, audit_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (iso_now(), event_type, severity, source_ip, summary[:500], encrypted, audit_hash),
        )
