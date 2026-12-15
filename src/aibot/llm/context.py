"""Context-window fitting with an extractive summary of older turns."""

from __future__ import annotations

from typing import Any


def estimate_tokens(messages: list[dict[str, Any]]) -> int:
    total = 0
    for message in messages:
        total += len(str(message.get("content", ""))) // 4 + 8
        tools = message.get("tool_calls")
        if tools:
            total += len(json_len(tools)) // 4
    return total


def json_len(value: object) -> str:
    import json

    return json.dumps(value, default=str)


def _extractive(messages: list[dict[str, Any]], limit: int = 1200) -> str:
    pieces: list[str] = []
    for message in messages:
        role = str(message.get("role", "user"))
        text = str(message.get("content", "")).strip().replace("\n", " ")
        if not text:
            continue
        pieces.append(f"{role}: {text[:240]}")
    summary = " | ".join(pieces)
    if len(summary) > limit:
        return summary[:limit] + "..."
    return summary


def fit_messages(
    messages: list[dict[str, Any]],
    max_tokens: int,
    keep_last: int = 8,
) -> list[dict[str, Any]]:
    """Drop the middle of a long transcript and replace it with a short summary."""
    if estimate_tokens(messages) <= max_tokens:
        return messages
    system = [message for message in messages if message.get("role") == "system"]
    rest = [message for message in messages if message.get("role") != "system"]
    if len(rest) <= keep_last:
        tail = rest[-2:] if len(rest) > 2 else rest
        head = rest[: len(rest) - len(tail)]
    else:
        tail = rest[-keep_last:]
        head = rest[:-keep_last]
    summary = _extractive(head)
    fitted = [
        *system,
        {
            "role": "system",
            "content": "Summary of earlier conversation (extractive, local):\n" + summary,
        },
        *tail,
    ]
    if estimate_tokens(fitted) > max_tokens and len(tail) > 2:
        return fit_messages([*system, *tail], max_tokens, keep_last=max(2, keep_last // 2))
    return fitted
