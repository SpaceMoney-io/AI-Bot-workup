"""Allowlist bound at enrollment. Everyone else is ignored."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class GateDecision:
    accepted: bool
    reason: str


class ChannelGate:
    def __init__(self, allowlist: dict[str, set[str]]) -> None:
        self.allowlist = {name: set(values) for name, values in allowlist.items()}

    def evaluate(self, channel: str, sender_id: str) -> GateDecision:
        allowed = self.allowlist.get(channel, set())
        sender = sender_id.strip()
        if channel == "email":
            sender = sender.lower()
        if not sender or sender not in allowed:
            return GateDecision(False, "sender is not the enrolled owner")
        return GateDecision(True, "owner")
