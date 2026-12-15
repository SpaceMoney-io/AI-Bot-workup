"""Apply the owner allowlist before a channel message can reach the model."""

from __future__ import annotations

from typing import Any

from aibot.channels.gate import ChannelGate


def handle_inbound(runtime: Any, channel: str, sender_id: str, text: str) -> bool:
    del text
    decision = ChannelGate(runtime.owner.allowlist()).evaluate(channel, sender_id)
    if decision.accepted:
        return True
    runtime.record_event(
        "channel_ignored",
        "medium",
        "",
        {
            "summary": f"Ignored {channel} message from a non-owner",
            "sender": sender_id,
            "channel": channel,
        },
    )
    return False
