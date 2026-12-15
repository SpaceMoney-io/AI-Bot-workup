"""Aggregate the local security log for the owner dashboard."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from aibot.config import Settings
from aibot.crypto import AesGcmCipher
from aibot.db import Database
from aibot.security.geo import lookup_ip
from aibot.security.posture import posture


def _decrypt(cipher: AesGcmCipher, blob: str) -> str:
    try:
        return cipher.decrypt(blob)
    except Exception:
        return ""


def build_dashboard(
    db: Database,
    cipher: AesGcmCipher,
    settings: Settings,
    *,
    enrolled: bool,
    vault_locked: bool,
    audit_result: dict[str, Any],
) -> dict[str, Any]:
    events = db.query("SELECT * FROM security_events ORDER BY id DESC LIMIT 300")
    public_events: list[dict[str, Any]] = []
    by_type: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    by_day: Counter[str] = Counter()
    points: dict[str, dict[str, Any]] = {}
    for row in events:
        by_type[str(row["event_type"])] += 1
        by_severity[str(row["severity"])] += 1
        day = str(row["ts"])[:10]
        by_day[day] += 1
        detail = _decrypt(cipher, str(row["detail_enc"]))
        item = {
            "id": row["id"],
            "ts": row["ts"],
            "event_type": row["event_type"],
            "severity": row["severity"],
            "source_ip": row["source_ip"],
            "summary": row["summary"],
            "audit_hash": row["audit_hash"],
        }
        public_events.append(item)
        located = lookup_ip(str(row["source_ip"])) if row["source_ip"] else None
        if located and located.get("lat"):
            key = str(located["country"])
            current = points.setdefault(
                key,
                {
                    "country": located["country"],
                    "lat": located["lat"],
                    "lon": located["lon"],
                    "count": 0,
                    "label": located.get("label", ""),
                },
            )
            current["count"] = int(current["count"]) + 1
        del detail
    inspections = []
    for row in db.query("SELECT * FROM inspections ORDER BY ts DESC LIMIT 50"):
        raw = _decrypt(cipher, str(row["report_enc"]))
        try:
            report = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            report = {}
        inspections.append(
            {
                "id": row["id"],
                "ts": row["ts"],
                "filename": row["filename"],
                "sha256": row["sha256"],
                "verdict": row["verdict"],
                "quarantined": bool(row["quarantined"]),
                "findings": report.get("findings", []) if isinstance(report, dict) else [],
            }
        )
    blocks = db.query(
        "SELECT ip, reason, until_ts, created_at FROM blocks ORDER BY created_at DESC"
    )
    timeline = [{"day": day, "count": by_day[day]} for day in sorted(by_day)]
    return {
        "posture": posture(
            settings,
            enrolled=enrolled,
            vault_locked=vault_locked,
            audit_ok=bool(audit_result.get("ok")),
        ),
        "audit": audit_result,
        "counts_by_type": dict(by_type),
        "counts_by_severity": dict(by_severity),
        "timeline": timeline,
        "map_points": list(points.values()),
        "events": public_events[:80],
        "inspections": inspections,
        "blocks": blocks,
    }


def render_report(dashboard: dict[str, Any]) -> str:
    lines = ["# AI-Bot security report", ""]
    lines.append("## Posture")
    for check in dashboard["posture"]:
        mark = "pass" if check["ok"] else "attention"
        lines.append(f"- {check['label']}: {mark}. {check['detail']}")
    lines.append("")
    lines.append("## Counts by type")
    for key, value in sorted(dashboard["counts_by_type"].items()):
        lines.append(f"- {key}: {value}")
    lines.append("")
    lines.append("## Recent events")
    for event in dashboard["events"][:40]:
        lines.append(
            f"- {event['ts']} [{event['severity']}] {event['event_type']}: {event['summary']}"
        )
    lines.append("")
    lines.append("## Inspections")
    for item in dashboard["inspections"][:20]:
        lines.append(f"- {item['filename']} {item['verdict']} {item['sha256']}")
    lines.append("")
    lines.append("This report was generated locally. No data was uploaded.")
    return "\n".join(lines) + "\n"
