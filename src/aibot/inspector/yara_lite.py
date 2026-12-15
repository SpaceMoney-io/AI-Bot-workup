"""A small YARA-subset matcher so bundled rules run without libyara."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Rule:
    name: str
    severity: str
    strings: list[bytes]


_HEAD_RE = re.compile(r"rule\s+([A-Za-z0-9_]+)\s*\{")
_STRING_RE = re.compile(r'\$[A-Za-z0-9_]*\s*=\s*"((?:\\.|[^"\\])*)"')
_SEVERITY_RE = re.compile(r'severity\s*=\s*"([^"]+)"')


def _unescape(value: str) -> bytes:
    return value.encode("utf-8").decode("unicode_escape").encode("latin1", errors="ignore")


def _body(text: str, start: int) -> tuple[str, int]:
    depth = 1
    cursor = start
    while cursor < len(text) and depth:
        char = text[cursor]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        cursor += 1
    return text[start : cursor - 1], cursor


def parse_rules(text: str) -> list[Rule]:
    rules: list[Rule] = []
    cursor = 0
    while True:
        match = _HEAD_RE.search(text, cursor)
        if match is None:
            break
        body, cursor = _body(text, match.end())
        severity_match = _SEVERITY_RE.search(body)
        severity = severity_match.group(1) if severity_match else "caution"
        strings = [_unescape(item) for item in _STRING_RE.findall(body)]
        if strings:
            rules.append(Rule(name=match.group(1), severity=severity, strings=strings))
    return rules


def load_rule_dir(path: Path) -> list[Rule]:
    rules: list[Rule] = []
    if not path.is_dir():
        return rules
    for item in sorted(path.glob("*.yar")):
        rules.extend(parse_rules(item.read_text(encoding="utf-8")))
    return rules


def match_rules(data: bytes, rules: list[Rule]) -> list[Rule]:
    hits: list[Rule] = []
    for rule in rules:
        if all(piece in data for piece in rule.strings):
            hits.append(rule)
    return hits
