"""Scrub secret values before they reach logs, the model, memory, or the audit log."""

from __future__ import annotations

import json
import logging
import string
import threading
import traceback

MIN_SECRET_LENGTH = 6
REDACTED = "[REDACTED]"
_ACTIVE: Redactor | None = None
_PATCHED = False

_B64URL = frozenset(string.ascii_letters + string.digits + "_-")
_B64 = frozenset(string.ascii_letters + string.digits + "+/=")
_DIGITS = frozenset(string.digits)
_HEX = frozenset(string.hexdigits)
_UPPER = frozenset(string.ascii_uppercase + string.digits)
_ACCOUNT = frozenset(string.ascii_letters + string.digits + "_-.")
_IDENT = frozenset(string.ascii_letters + string.digits + "_-")
_TOKEN = frozenset(string.ascii_letters + string.digits + "_-./+=")
_ALNUM = frozenset(string.ascii_letters + string.digits)

Span = tuple[int, int]

_SENSITIVE_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "key",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "client_secret",
        "authorization",
        "x_api_key",
        "secret_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "session_token",
        "webhook_secret",
        "signing_secret",
        "api_secret",
        "client_key",
        "privatekey",
    }
)

_AUTH_SCHEMES = ("negotiate", "bearer", "digest", "apikey", "basic", "token")
_GITHUB_PREFIXES = ("github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_")
_SLACK_PREFIXES = ("xoxb-", "xoxp-", "xoxa-")


def _at(text: str, index: int, literal: str) -> bool:
    return text[index : index + len(literal)].lower() == literal


def _is_boundary_before(text: str, index: int) -> bool:
    if index <= 0:
        return True
    prev = text[index - 1]
    return prev not in _ALNUM and prev != "_"


def _is_boundary_after(text: str, index: int) -> bool:
    if index >= len(text):
        return True
    nxt = text[index]
    return nxt not in _ALNUM and nxt != "_"


def _marker_end(text: str, index: int) -> int:
    if _at(text, index, "[redacted]"):
        index += len("[redacted]")
        while index < len(text) and text[index] == "]":
            index += 1
        return index
    if text.startswith("***", index):
        return index + 3
    return index


def _skip_hspace(text: str, index: int) -> int:
    while index < len(text) and text[index] in " \t":
        index += 1
    return index


def _take(text: str, index: int, chars: frozenset[str]) -> int:
    while index < len(text) and text[index] in chars:
        index += 1
    return index


def _hex_value(text: str) -> int | None:
    if not text or any(ch not in _HEX for ch in text):
        return None
    return int(text, 16)


class _View:
    def __init__(self, text: str, starts: list[int], ends: list[int]) -> None:
        self.text = text
        self.starts = starts
        self.ends = ends

    def original_span(self, start: int, end: int) -> Span:
        if start >= end:
            return (
                self.starts[start] if start < len(self.starts) else 0,
                self.starts[start] if start < len(self.starts) else 0,
            )
        return (self.starts[start], self.ends[end - 1])


def _decode_pass(view: _View) -> _View:
    text = view.text
    n = len(text)
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    i = 0
    while i < n:
        consumed = 0
        decoded = ""
        if text[i] == "%" and i + 2 < n:
            value = _hex_value(text[i + 1 : i + 3])
            if value is not None:
                decoded = chr(value)
                consumed = 3
        if not consumed and text[i] == "\\" and i + 1 < n:
            if text[i + 1] == "/":
                decoded = "/"
                consumed = 2
            elif text[i + 1] in "uU" and i + 5 < n:
                value = _hex_value(text[i + 2 : i + 6])
                if value is not None:
                    decoded = chr(value)
                    consumed = 6
        if not consumed and text[i] == "&" and i + 3 < n and text[i + 1] == "#":
            j = i + 2
            if j < n and text[j] in "xX":
                k = j + 1
                while k < n and text[k] in _HEX and k - (j + 1) < 6:
                    k += 1
                if k > j + 1 and k < n and text[k] == ";":
                    value = _hex_value(text[j + 1 : k])
                    if value is not None and value < 0x110000:
                        decoded = chr(value)
                        consumed = k + 1 - i
            else:
                k = j
                while k < n and text[k] in _DIGITS and k - j < 7:
                    k += 1
                if k > j and k < n and text[k] == ";":
                    value = int(text[j:k])
                    if value < 0x110000:
                        decoded = chr(value)
                        consumed = k + 1 - i
        if consumed:
            out.append(decoded)
            starts.append(view.starts[i])
            ends.append(view.ends[i + consumed - 1])
            i += consumed
            continue
        out.append(text[i])
        starts.append(view.starts[i])
        ends.append(view.ends[i])
        i += 1
    return _View("".join(out), starts, ends)


def _normalized_view(text: str) -> _View:
    starts = list(range(len(text)))
    ends = [index + 1 for index in starts]
    view = _View(text, starts, ends)
    view = _decode_pass(view)
    view = _decode_pass(view)
    return view


def _credential_shaped(token: str) -> bool:
    if not token:
        return False
    core = token.strip("\"',;")
    if not core or core in {"[REDACTED]", "[redacted]", "***"}:
        return False
    if core.startswith("{") or core.endswith("}") or "(" in core or ")" in core:
        return False
    has_digit = any(ch.isdigit() for ch in core)
    has_symbol = any(ch in "/+=._-" for ch in core)
    if len(core) >= 8 and (has_digit or has_symbol):
        return True
    if len(core) >= 16 and has_digit:
        return True
    if len(core) >= 20 and core.isalnum():
        return True
    return False


def _value_end(text: str, index: int, stop: str) -> int:
    n = len(text)
    while index < n and text[index] not in stop:
        index += 1
    return index


def _scan_webhooks(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    hosts = ("discordapp.com", "discord.com")
    while i < n:
        if text[i] not in "dD":
            i += 1
            continue
        host = next((item for item in hosts if _at(text, i, item)), "")
        if not host or not _is_boundary_before(text, i):
            i += 1
            continue
        j = i + len(host)
        if j < n and text[j] == ".":
            j += 1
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
                        spans.append((i, token_end))
                        i = token_end
                        matched = True
        if not matched:
            i += 1
    return spans


def _scan_chat_webhooks(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        start = -1
        if _at(text, i, "hooks.slack.com/services/"):
            start = i
            end = i + len("hooks.slack.com/services/")
            end = _value_end(text, end, " \t\r\n\"'<>")
            if end > i + len("hooks.slack.com/services/"):
                spans.append((start, end))
                i = end
                continue
        if _at(text, i, "webhook.office.com/"):
            start = i
            end = _value_end(text, i + len("webhook.office.com/"), " \t\r\n\"'<>")
            if end > i + len("webhook.office.com/"):
                spans.append((start, end))
                i = end
                continue
        if _at(text, i, "outlook.office.com/webhook/"):
            start = i
            end = _value_end(text, i + len("outlook.office.com/webhook/"), " \t\r\n\"'<>")
            if end > i + len("outlook.office.com/webhook/"):
                spans.append((start, end))
                i = end
                continue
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
        if not scheme or not _is_boundary_before(text, i):
            i += 1
            continue
        j = i + len(scheme)
        if not _is_boundary_after(text, j) and not (j < n and text[j] in " \t+"):
            i += 1
            continue
        start = j
        while start < n and text[start] in " \t+":
            start += 1
        if start == j:
            i += 1
            continue
        quote = ""
        if start < n and text[start] in "\"'":
            quote = text[start]
            start += 1
        account_end = _marker_end(text, start)
        if account_end == start:
            account_end = _take(text, start, _ACCOUNT)
        if quote and account_end < n and text[account_end] == quote:
            account_end += 1
        cursor = account_end
        while cursor < n and text[cursor] in " \t":
            cursor += 1
        if account_end > start and cursor < n and text[cursor] == ":":
            end = cursor + 1
            while end < n and text[end] in " \t":
                end += 1
            while True:
                marker = _marker_end(text, end)
                if marker == end:
                    break
                end = _skip_hspace(text, marker)
            sig_end = _take(text, end, _B64)
            if sig_end > end:
                spans.append((i, sig_end))
                i = sig_end
                continue
        i += 1
    return spans


def _scan_auth(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        scheme = ""
        if text[i].lower() in "bdnat":
            scheme = next((item for item in _AUTH_SCHEMES if _at(text, i, item)), "")
        if not scheme or not _is_boundary_before(text, i):
            i += 1
            continue
        j = i + len(scheme)
        if not _is_boundary_after(text, j):
            i += 1
            continue
        k = j
        while k < n and text[k] in " \t":
            k += 1
        separated = k > j
        marked = False
        while True:
            marker = _marker_end(text, k)
            if marker == k:
                break
            marked = True
            while k < n and text[k] in " \t":
                k += 1
                break
            k = marker
            while k < n and text[k] in " \t":
                k += 1
        if not separated and not marked:
            i += 1
            continue
        end = k
        stop = " \t\r\n" if scheme == "digest" else " \t\r\n\"'"
        while end < n and text[end] not in stop:
            end += 1
        token = text[k:end]
        if marked and not _credential_shaped(token):
            i += 1
            continue
        if not _credential_shaped(token):
            i += 1
            continue
        if scheme == "digest":
            cursor = end
            while cursor < n and text[cursor] in " \t,":
                nxt = cursor
                while nxt < n and text[nxt] in " \t,":
                    nxt += 1
                piece_end = nxt
                while piece_end < n and text[piece_end] not in " \t\r\n":
                    piece_end += 1
                piece = text[nxt:piece_end]
                if "=" in piece or piece.endswith(","):
                    cursor = piece_end
                    end = piece_end
                    continue
                break
        spans.append((i, end))
        i = max(end, i + 1)
    return spans


def _scan_prefixed_tokens(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        matched = False
        if _is_boundary_before(text, i):
            for prefix in _GITHUB_PREFIXES:
                if _at(text, i, prefix):
                    end = _take(text, i + len(prefix), _B64URL | frozenset("_"))
                    minimum = 30 if prefix != "github_pat_" else 40
                    if end - (i + len(prefix)) >= minimum:
                        spans.append((i, end))
                        i = end
                        matched = True
                    break
            if not matched and _at(text, i, "sk-"):
                end = i + 3
                if _at(text, i, "sk-ant-"):
                    end = i + len("sk-ant-")
                end = _take(text, end, _B64URL)
                if end - i >= 20:
                    spans.append((i, end))
                    i = end
                    matched = True
            if not matched:
                for prefix in _SLACK_PREFIXES:
                    if _at(text, i, prefix):
                        end = i + len(prefix)
                        while end < n and (text[end] in _ALNUM or text[end] == "-"):
                            end += 1
                        if end - i >= 20:
                            spans.append((i, end))
                            i = end
                            matched = True
                        break
            if not matched and text.startswith("AIza", i):
                end = _take(text, i + 4, _B64URL)
                if end - i >= 30:
                    spans.append((i, end))
                    i = end
                    matched = True
        if not matched:
            i += 1
    return spans


def _scan_access_keys(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        if text.startswith(("AKIA", "ASIA"), i) and _is_boundary_before(text, i):
            end = i + 4
            while end < n and end < i + 20 and text[end] in _UPPER:
                end += 1
            if end == i + 20 and _is_boundary_after(text, end):
                spans.append((i, end))
                i = end
                continue
        i += 1
    return spans


def _scan_aws_secrets(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] in _B64 and (i == 0 or text[i - 1] not in _B64 or text[i - 1] == "/"):
            end = i + 40
            if end <= n:
                chunk = text[i:end]
                if (
                    all(ch in _B64 for ch in chunk)
                    and any(ch.isupper() for ch in chunk)
                    and any(ch.islower() for ch in chunk)
                    and any(ch.isdigit() for ch in chunk)
                    and (end == n or text[end] not in _B64 or text[end] == "/")
                ):
                    spans.append((i, end))
                    i = end
                    continue
        i += 1
    return spans


def _scan_pem(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    begin = "-----BEGIN "
    while i < n:
        found = text.find(begin, i)
        if found < 0:
            break
        header_end = text.find("-----", found + len(begin))
        if header_end < 0:
            break
        header = text[found + len(begin) : header_end]
        if "PRIVATE KEY" not in header.upper():
            i = found + len(begin)
            continue
        end_marker = text.find("-----END ", header_end)
        if end_marker < 0:
            spans.append((found, n))
            break
        end_close = text.find("-----", end_marker + len("-----END "))
        if end_close < 0:
            spans.append((found, n))
            break
        spans.append((found, end_close + 5))
        i = end_close + 5
    return spans


def _scan_sas(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        if _at(text, i, "sig=") and _is_boundary_before(text, i):
            start = i + 4
            end = start
            while end < n and text[end] not in " \t\r\n&\"'<>":
                end += 1
            if end > start:
                spans.append((start, end))
                i = end
                continue
        i += 1
    return spans


def _scan_userinfo(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        found = text.find("://", i)
        if found < 0:
            break
        start = found + 3
        at = text.find("@", start)
        if at < 0:
            break
        slash = text.find("/", start)
        space = start
        while space < n and not text[space].isspace() and text[space] not in "\"'<>":
            space += 1
        limit = space
        if slash >= 0:
            limit = min(limit, slash)
        if at > limit:
            i = found + 3
            continue
        colon = text.find(":", start, at)
        if colon >= 0 and colon + 1 < at:
            spans.append((colon + 1, at))
        i = at + 1
    return spans


def _normalize_name(name: str) -> str:
    return name.lower().replace("-", "_")


def _sensitive_name(key: object) -> bool:
    if not isinstance(key, str) or not key:
        return False
    return _normalize_name(key) in _SENSITIVE_NAMES


def _scan_assignments(text: str) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] not in _IDENT:
            i += 1
            continue
        if not _is_boundary_before(text, i):
            i += 1
            while i < n and text[i] in _IDENT:
                i += 1
            continue
        end_name = i
        while end_name < n and text[end_name] in _IDENT:
            end_name += 1
        name = text[i:end_name]
        j = end_name
        quoted_key = False
        if j < n and text[j] in "\"'":
            quoted_key = True
            j += 1
        j = _skip_hspace(text, j)
        if j < n and (text[j] == "=" or text[j] == ":"):
            sep = text[j]
            j += 1
        else:
            i = end_name
            continue
        if not _sensitive_name(name):
            i = end_name
            continue
        j = _skip_hspace(text, j)
        if j >= n:
            break
        quote = text[j] if text[j] in "\"'" else ""
        if quote:
            start = j + 1
            end = start
            while end < n and text[end] != quote and text[end] not in "\n\r":
                if text[end] == "\\" and end + 1 < n:
                    end += 2
                else:
                    end += 1
            value = text[start:end]
            if value and _assignment_value_secret(value, quoted=True):
                spans.append((start, end))
            i = end + 1 if end < n else n
            continue
        if text[j] in "{[(":
            i = j + 1
            continue
        end = j
        while end < n and text[end] not in " \t\r\n&;\"'<>},":
            end += 1
        value = text[j:end]
        if end < n and text[end] == "(":
            i = end
            continue
        if value and _assignment_value_secret(value, quoted=False):
            spans.append((j, end))
        i = max(end, end_name)
        del sep, quoted_key
    return spans


def _code_expression(value: str) -> bool:
    if not value:
        return False
    if any(ch in value for ch in "[](){}"):
        return True
    if "." in value:
        parts = value.split(".")
        if all(part.isidentifier() for part in parts if part):
            return True
    return False


def _assignment_value_secret(value: str, quoted: bool) -> bool:
    if value in {REDACTED, "[redacted]", "***"}:
        return False
    if value.startswith("{") or value.endswith("}"):
        return False
    if any(ch in value for ch in "()"):
        return False
    if _code_expression(value):
        return False
    if not quoted and value.isidentifier() and not any(ch.isdigit() for ch in value):
        return False
    if quoted and not any(ch.isdigit() for ch in value):
        return False
    if quoted and all(ch.isalnum() for ch in value):
        return False
    if _credential_shaped(value):
        return True
    if quoted and len(value) >= 8 and any(ch.isdigit() for ch in value):
        return True
    return False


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
            if parts[p].startswith("eyJ") and len(parts[p]) >= 10 and parts[p + 1]:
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
        if start >= end:
            continue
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
    view = _normalized_view(text)
    raw = (
        _scan_webhooks(view.text)
        + _scan_chat_webhooks(view.text)
        + _scan_shared_keys(view.text)
        + _scan_auth(view.text)
        + _scan_prefixed_tokens(view.text)
        + _scan_access_keys(view.text)
        + _scan_aws_secrets(view.text)
        + _scan_pem(view.text)
        + _scan_sas(view.text)
        + _scan_userinfo(view.text)
        + _scan_assignments(view.text)
        + _scan_jwts(view.text)
    )
    mapped: list[Span] = []
    for start, end in raw:
        if start < end:
            mapped.append(view.original_span(start, end))
    return mapped


def _exact_spans(text: str, secrets: list[str]) -> list[Span]:
    spans: list[Span] = []
    for secret in secrets:
        index = text.find(secret)
        while index != -1:
            spans.append((index, index + len(secret)))
            index = text.find(secret, index + 1)
    if secrets:
        view = _normalized_view(text)
        if view.text != text:
            for secret in secrets:
                index = view.text.find(secret)
                while index != -1:
                    spans.append(view.original_span(index, index + len(secret)))
                    index = view.text.find(secret, index + 1)
    return spans


def _redact_value(value: object, known: list[str], replacement: str) -> object:
    if isinstance(value, str):
        return _apply_spans(value, _pattern_spans(value) + _exact_spans(value, known), replacement)
    if isinstance(value, list):
        return [_redact_value(item, known, replacement) for item in value]
    if isinstance(value, dict):
        mapped: dict[object, object] = {}
        for key, item in value.items():
            new_key = _redact_value(key, known, replacement) if isinstance(key, str) else key
            if _sensitive_name(key) and item not in ("", None):
                mapped[new_key] = replacement
            else:
                mapped[new_key] = _redact_value(item, known, replacement)
        return mapped
    return value


def _clean(
    text: str,
    secrets: list[str] | None = None,
    replacement: str = REDACTED,
) -> str:
    if not text:
        return text
    known = secrets or []
    stripped = text.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, (dict, list)):
            try:
                result = _redact_value(parsed, known, replacement)
            except RecursionError:
                result = parsed
            if result != parsed:
                return json.dumps(result, ensure_ascii=True)
            cleaned = _apply_spans(
                text, _pattern_spans(text) + _exact_spans(text, known), replacement
            )
            return cleaned
    return _apply_spans(text, _pattern_spans(text) + _exact_spans(text, known), replacement)


def redact_patterns(text: str, replacement: str = REDACTED, known: list[str] | None = None) -> str:
    return _clean(text, known, replacement=replacement)


def scrub_exception_text(value: object) -> str:
    return _clean(str(value))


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
        if isinstance(value, tuple):
            return tuple(self.scrub_obj(item) for item in value)
        if isinstance(value, dict):
            mapped: dict[object, object] = {}
            for key, item in value.items():
                new_key: object = self.scrub(key) if isinstance(key, str) else key
                if _sensitive_name(key) and item not in ("", None):
                    mapped[new_key] = REDACTED
                else:
                    mapped[new_key] = self.scrub_obj(item)
            return mapped
        if isinstance(value, BaseException):
            return self.scrub(str(value))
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
                elif isinstance(record.msg, (dict, list, tuple)):
                    record.msg = active.scrub_obj(record.msg)
                elif record.msg is not None:
                    record.msg = active.scrub(str(record.msg))
                if isinstance(record.args, tuple):
                    record.args = tuple(_scrub_arg(active, arg) for arg in record.args)
                elif isinstance(record.args, dict):
                    record.args = {key: _scrub_arg(active, val) for key, val in record.args.items()}
                if combined is not None:
                    safe_combined = active.scrub(combined)
                    if safe_combined != combined:
                        record.msg = safe_combined
                        record.args = ()
                if record.exc_info:
                    rendered = "".join(traceback.format_exception(*record.exc_info))
                    record.exc_text = active.scrub(rendered)
                    record.exc_info = None
                elif record.exc_text:
                    record.exc_text = active.scrub(record.exc_text)
                if record.stack_info:
                    record.stack_info = active.scrub(record.stack_info)
            original(logger, record)

        logging.Logger.handle = handle  # type: ignore[assignment, method-assign]
        _PATCHED = True


def _scrub_arg(active: Redactor, arg: object) -> object:
    if isinstance(arg, str):
        return active.scrub(arg)
    if isinstance(arg, (dict, list, tuple)):
        return active.scrub_obj(arg)
    if isinstance(arg, BaseException):
        return active.scrub(str(arg))
    return arg
