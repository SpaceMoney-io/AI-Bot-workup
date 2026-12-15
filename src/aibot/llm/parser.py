"""Parse tool calls from models that have no native function-calling API."""

from __future__ import annotations

import ast
import json
import re
import uuid
from typing import Any

from aibot.llm.types import ToolCall
from aibot.security.injection import strip_untrusted_regions

_THINK_RE = re.compile(
    r"<think>.*?</think>|<\|think\|>.*?<\|/think\|>|◁think▷.*?◁/think▷",
    re.IGNORECASE | re.DOTALL,
)
_FENCE_RE = re.compile(r"```(?:json|tool|tool_call)?\s*([\s\S]*?)```", re.IGNORECASE)
_REACT_RE = re.compile(
    r"Action:\s*([A-Za-z0-9_-]+)\s*Action Input:\s*(\{.*?\}|.+?)(?=\nAction:|\nObservation:|\Z)",
    re.DOTALL,
)
_TAG_RE = re.compile(r"<tool_call>\s*([\s\S]*?)\s*</tool_call>", re.IGNORECASE)


def strip_think(text: str) -> str:
    return _THINK_RE.sub("", text or "").strip()


def repair_json(raw: str) -> Any:
    candidate = raw.strip()
    if not candidate:
        raise ValueError("empty")
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        pass
    trimmed = re.sub(r",\s*([}\]])", r"\1", candidate)
    try:
        return json.loads(trimmed)
    except json.JSONDecodeError:
        pass
    start_obj = trimmed.find("{")
    start_arr = trimmed.find("[")
    starts = [item for item in (start_obj, start_arr) if item >= 0]
    if not starts:
        raise ValueError("no json")
    sliced = trimmed[min(starts) :]
    try:
        return json.loads(sliced)
    except json.JSONDecodeError:
        pass
    try:
        value = ast.literal_eval(sliced)
    except (SyntaxError, ValueError) as exc:
        raise ValueError("unrepairable json") from exc
    if not isinstance(value, (dict, list)):
        raise ValueError("not an object")
    return value


def _call_from_obj(obj: Any, known: set[str]) -> ToolCall | None:
    if isinstance(obj, list):
        return None
    if not isinstance(obj, dict):
        return None
    name = obj.get("tool") or obj.get("name") or obj.get("tool_name")
    if not isinstance(name, str) or name not in known:
        return None
    arguments = obj.get("arguments", obj.get("args", obj.get("parameters", {})))
    if isinstance(arguments, str):
        try:
            arguments = repair_json(arguments)
        except ValueError:
            arguments = {"input": arguments}
    if not isinstance(arguments, dict):
        arguments = {"input": arguments}
    call_id = obj.get("id")
    if not isinstance(call_id, str) or not call_id:
        call_id = "call_" + uuid.uuid4().hex[:12]
    return ToolCall(id=call_id, name=name, arguments=arguments)


def _collect(blob: str, known: set[str]) -> list[ToolCall]:
    try:
        parsed = repair_json(blob)
    except ValueError:
        return []
    items = parsed if isinstance(parsed, list) else [parsed]
    calls: list[ToolCall] = []
    for item in items:
        call = _call_from_obj(item, known)
        if call is not None:
            calls.append(call)
    return calls


def parse_tool_calls(text: str, known: set[str]) -> list[ToolCall]:
    """Extract tool calls. Regions marked untrusted are ignored."""
    visible = strip_think(strip_untrusted_regions(text or ""))
    found: list[ToolCall] = []
    for match in _FENCE_RE.finditer(visible):
        found.extend(_collect(match.group(1), known))
    for match in _TAG_RE.finditer(visible):
        found.extend(_collect(match.group(1), known))
    if not found:
        found.extend(_collect(visible, known))
    for match in _REACT_RE.finditer(visible):
        name = match.group(1).strip()
        if name not in known:
            continue
        raw_input = match.group(2).strip()
        try:
            arguments = repair_json(raw_input)
        except ValueError:
            arguments = {"input": raw_input}
        if not isinstance(arguments, dict):
            arguments = {"input": arguments}
        found.append(ToolCall(id="call_" + uuid.uuid4().hex[:12], name=name, arguments=arguments))
    unique: list[ToolCall] = []
    seen: set[tuple[str, str]] = set()
    for call in found:
        key = (call.name, json.dumps(call.arguments, sort_keys=True, default=str))
        if key in seen:
            continue
        seen.add(key)
        unique.append(call)
    return unique
