"""Scrub secret values before they reach logs, the model, memory, or the audit log."""

from __future__ import annotations

import logging
import threading

MIN_SECRET_LENGTH = 6
REDACTED = "[REDACTED]"
_ACTIVE: Redactor | None = None
_PATCHED = False


class Redactor:
    def __init__(self) -> None:
        self._groups: dict[str, set[str]] = {}
        self._lock = threading.Lock()

    def add(self, secret: str, group: str = "default") -> None:
        if not secret or len(secret) < MIN_SECRET_LENGTH:
            return
        with self._lock:
            self._groups.setdefault(group, set()).add(secret)

    def clear_group(self, group: str) -> None:
        with self._lock:
            self._groups.pop(group, None)

    def secrets(self) -> list[str]:
        with self._lock:
            values: set[str] = set()
            for group in self._groups.values():
                values.update(group)
            return sorted(values, key=len, reverse=True)

    def scrub(self, text: str) -> str:
        if not text:
            return text
        redacted = text
        for secret in self.secrets():
            if secret in redacted:
                redacted = redacted.replace(secret, REDACTED)
        return redacted

    def scrub_obj(self, value: object) -> object:
        if isinstance(value, str):
            return self.scrub(value)
        if isinstance(value, list):
            return [self.scrub_obj(item) for item in value]
        if isinstance(value, dict):
            return {str(key): self.scrub_obj(item) for key, item in value.items()}
        return value

    def install_log_filter(self) -> None:
        """Scrub every log record before handlers, including propagated ones."""
        global _ACTIVE, _PATCHED
        _ACTIVE = self
        if _PATCHED:
            return
        original = logging.Logger.handle

        def handle(logger: logging.Logger, record: logging.LogRecord) -> None:
            active = _ACTIVE
            if active is not None:
                if isinstance(record.msg, str):
                    record.msg = active.scrub(record.msg)
                if isinstance(record.args, tuple):
                    record.args = tuple(
                        active.scrub(arg) if isinstance(arg, str) else arg for arg in record.args
                    )
                elif isinstance(record.args, dict):
                    record.args = {
                        key: active.scrub(val) if isinstance(val, str) else val
                        for key, val in record.args.items()
                    }
            original(logger, record)

        logging.Logger.handle = handle  # type: ignore[assignment, method-assign]
        _PATCHED = True
