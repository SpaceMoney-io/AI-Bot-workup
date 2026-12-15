"""Minimal MCP stdio client (Content-Length framing, JSON-RPC)."""

from __future__ import annotations

import json
from typing import Any


def encode_message(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def decode_frames(buffer: bytes) -> tuple[list[dict[str, Any]], bytes]:
    messages: list[dict[str, Any]] = []
    while True:
        separator = buffer.find(b"\r\n\r\n")
        if separator < 0:
            break
        header = buffer[:separator].decode("ascii", errors="replace")
        length = None
        for line in header.split("\r\n"):
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
        if length is None:
            raise ValueError("MCP frame missing Content-Length")
        start = separator + 4
        if len(buffer) < start + length:
            break
        body = buffer[start : start + length]
        messages.append(json.loads(body.decode("utf-8")))
        buffer = buffer[start + length :]
    return messages, buffer


class MCPError(Exception):
    pass


def initialize_request() -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "aibot", "version": "0.1.0"},
        },
    }


def tools_list_request(request_id: int = 2) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": {}}


def tools_call_request(name: str, arguments: dict[str, Any], request_id: int = 3) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
