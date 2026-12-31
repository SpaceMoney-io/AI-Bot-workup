"""Scrub secret values before they reach logs, the model, memory, or the audit log."""

from __future__ import annotations

import json
import logging
import string
import threading

MIN_SECRET_LENGTH = 6
REDACTED = "[REDACTED]"
_ACTIVE: Redactor | None = None
_PATCHED = False


_B64URL = frozenset(string.ascii_letters + string.digits + "_-")
_B64 = frozenset(string.ascii_letters + string.digits + "+/=")
_DIGITS = frozenset(string.digits)
_UPPER = frozenset(string.ascii_uppercase + string.digits)
_ACCOUNT = frozenset(string.ascii_letters + string.digits + "_-.")
_SENSITIVE_NAMES = ("password", "secret", "token", "key")
_WEBHOOK_HOSTS = ("discordapp.com", "discord.com")

Span = tuple[int, int]


def _at(text: str, index: int, literal: str) -> bool:
    return text[index : index + len(literal)].lower() == literal


def _marker_end(text: str, index: int) -> int:
    if _at(text, index, "[redacted]"):
        index += len("[redacted]")
        while index < len(text) and text[index] == "]":
            index += 1
    return index


def _skip_space(text: str, index: int) -> int:
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def _take(text: str, index: int, chars: frozenset[str]) -> int:
    while index < len(text) and text[index] in chars:
        index += 1
    return index


def _scan_webhooks(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] not in "dD":
            i += 1
            continue
        host = next((h for h in _WEBHOOK_HOSTS if _at(text, i, h)), "")
        if not host:
            i += 1
            continue
        j = i + len(host)
        matched = False
        if _at(text, j, "/api/"):
            j += 5
            if j < n and text[j] in "vV":
                version_end = _take(text, j + 1, _DIGITS)
                if version_end > j + 1 and version_end < n and text[version_end] == "/":
                    j = version_end + 1
            if _at(text, j, "webhooks/"):
                j += len("webhooks/")
                id_end = _take(text, j, _DIGITS)
                if id_end > j and id_end < n and text[id_end] == "/":
                    token_end = _take(text, id_end + 1, _B64URL)
                    if token_end > id_end + 1:
                        start = i
                        spans.append((start, token_end))
                        i = token_end
                        matched = True
        if not matched:
            i += 1
    return spans


def _scan_shared_keys(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        scheme = ""
        if text[i] in "sS":
            if _at(text, i, "sharedkeylite"):
                scheme = "sharedkeylite"
            elif _at(text, i, "sharedkey"):
                scheme = "sharedkey"
        if not scheme:
            i += 1
            continue
        j = i + len(scheme)
        start = _skip_space(text, j)
        if start == j:
            i += 1
            continue
        account_end = _marker_end(text, start)
        if account_end == start:
            account_end = _take(text, start, _ACCOUNT)
        if account_end > start and account_end < n and text[account_end] == ":":
            end = account_end + 1
            while True:
                marker = _marker_end(text, end)
                if marker == end:
                    break
                end = _skip_space(text, marker)
            end = _take(text, end, _B64)
            if end > account_end + 1:
                spans.append((i, end))
                i = end
                continue
        i = max(i + 1, account_end - len("sharedkeylite"))
    return spans


def _scan_auth(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        scheme = ""
        if text[i] in "bB":
            if _at(text, i, "bearer"):
                scheme = "bearer"
            elif _at(text, i, "basic"):
                scheme = "basic"
        if not scheme:
            i += 1
            continue
        j = i + len(scheme)
        k = _skip_space(text, j)
        separated = k > j
        marked = False
        while True:
            marker = _marker_end(text, k)
            if marker == k:
                break
            marked = True
            k = _skip_space(text, marker)
        if not separated and not marked:
            i += 1
            continue
        end = k
        while end < n and not text[end].isspace():
            end += 1
        if end > k or marked:
            spans.append((i, end))
            i = end
        else:
            i = end if end > i else i + 1
    return spans


def _scan_access_keys(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        if text.startswith(("AKIA", "ASIA"), i):
            end = i + 4
            while end < n and end < i + 20 and text[end] in _UPPER:
                end += 1
            if end == i + 20:
                spans.append((i, end))
                i = end
                continue
        i += 1
    return spans


def _scan_assignments(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        name = ""
        if text[i] in "pPkKsStT":
            name = next((item for item in _SENSITIVE_NAMES if _at(text, i, item)), "")
        if not name:
            i += 1
            continue
        j = i + len(name)
        quoted_key = False
        if j < n and text[j] in "\"'":
            quoted_key = True
            j += 1
        while j < n and text[j] in " \t":
            j += 1
        if j < n and (text[j] == "=" or (quoted_key and text[j] == ":")):
            j += 1
        else:
            i += 1
            continue
        while j < n and text[j] in " \t":
            j += 1
        if j >= n:
            break
        quote = text[j] if text[j] in "\"'" else ""
        if quote:
            start = j + 1
            end = start
            while end < n and text[end] != quote:
                if text[end] == "\\" and end + 1 < n:
                    end += 2
                else:
                    end += 1
            if end > start:
                spans.append((start, end))
            i = end + 1 if end < n else n
            continue
        end = j
        while end < n and not text[end].isspace() and text[end] not in "&;\"'<>}":
            end += 1
        if end > j:
            if not (_marker_end(text, j) == end):
                spans.append((j, end))
            i = end
        else:
            i = max(i + 1, j)
    return spans


def _scan_jwts(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] not in _B64URL and text[i] != ".":
            i += 1
            continue
        start = i
        while i < n and (text[i] in _B64URL or text[i] == "."):
            i += 1
        parts = text[start:i].split(".")
        offsets: list[int] = []
        offset = start
        for part in parts:
            offsets.append(offset)
            offset += len(part) + 1
        p = 0
        while p + 2 < len(parts):
            if parts[p].startswith("eyJ") and parts[p + 1]:
                end_part = p + 2
                end = offsets[end_part] + len(parts[end_part])
                spans.append((offsets[p], end))
                p = end_part + 1
            else:
                p += 1
    return spans


def _apply_spans(text: str, spans: list[Span], replacement: str = REDACTED) -> str:
    if not spans:
        return text
    spans = sorted(spans)
    merged: list[Span] = []
    for start, end in spans:
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    out: list[str] = []
    cursor = 0
    for start, end in merged:
        out.append(text[cursor:start])
        out.append(replacement)
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


def _pattern_spans(text: str) -> list[Span]:
    return (
        _scan_webhooks(text)
        + _scan_shared_keys(text)
        + _scan_auth(text)
        + _scan_access_keys(text)
        + _scan_assignments(text)
        + _scan_jwts(text)
    )


def _sensitive_name(key: str) -> bool:
    return key.lower().endswith(_SENSITIVE_NAMES)


def _exact_spans(text: str, secrets: list[str]) -> list[Span]:
    spans: list[Span] = []
    for secret in secrets:
        index = text.find(secret)
        while index != -1:
            spans.append((index, index + len(secret)))
            index = text.find(secret, index + 1)
    return spans


def _clean(
    text: str,
    secrets: list[str] | None = None,
    replacement: str = REDACTED,
) -> str:
    if not text:
        return text
    known = secrets or []

    def clean_string(value: str) -> str:
        return _apply_spans(value, _pattern_spans(value) + _exact_spans(value, known), replacement)

    stripped = text.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, (dict, list)):
            changed = False

            def walk(value: object) -> object:
                nonlocal changed
                if isinstance(value, str):
                    cleaned = clean_string(value)
                    if cleaned != value:
                        changed = True
                    return cleaned
                if isinstance(value, list):
                    return [walk(item) for item in value]
                if isinstance(value, dict):
                    mapped: dict[object, object] = {}
                    for key, item in value.items():
                        new_key = walk(key)
                        if _sensitive_name(key) and isinstance(item, str) and item:
                            if item != replacement:
                                changed = True
                            mapped[new_key] = replacement
                        else:
                            mapped[new_key] = walk(item)
                    return mapped
                return value

            try:
                result = walk(parsed)
                if changed:
                    return json.dumps(result, ensure_ascii=True)
                return text
            except RecursionError:
                return clean_string(text)
    return clean_string(text)


def redact_patterns(text: str, replacement: str = REDACTED, known: list[str] | None = None) -> str:
    return _clean(text, known, replacement=replacement)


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
        known = self.secrets()
        redacted = _clean(text, known)
        for secret in known:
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
                combined: str | None = None
                if record.args:
                    try:
                        combined = record.getMessage()
                    except (TypeError, ValueError, KeyError):
                        combined = None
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
                if combined is not None:
                    safe_combined = active.scrub(combined)
                    if safe_combined != combined:
                        record.msg = safe_combined
                        record.args = ()
            original(logger, record)

        logging.Logger.handle = handle  # type: ignore[assignment, method-assign]
        _PATCHED = True
