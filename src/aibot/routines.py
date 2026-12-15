"""Cron helpers for owner-authored routines."""

from __future__ import annotations

from datetime import datetime, timedelta

from croniter import croniter


def is_due(expression: str, last_run: datetime | None, now: datetime) -> bool:
    if not expression.strip():
        return False
    base = last_run or (now - timedelta(days=1))
    if base.tzinfo is not None:
        base = base.replace(tzinfo=None)
        now = now.replace(tzinfo=None)
    nxt = croniter(expression, base).get_next(datetime)
    return bool(nxt <= now)
