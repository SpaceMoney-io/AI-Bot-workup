"""Owner-controlled permission decisions. The model does not get a vote."""

from __future__ import annotations

from aibot.security.injection import ALWAYS_CONFIRM, PRIVILEGED_TOOLS

MUTATING = PRIVILEGED_TOOLS | frozenset(
    {
        "file_write",
        "file_delete",
        "remember",
        "journal_add",
        "paper_order",
        "routine_create",
        "download",
        "scaffold_site",
        "bid_worksheet",
        "schedule_post",
        "image_generate",
    }
)


def decide(
    tool: str,
    *,
    mode: str,
    allow: set[str],
    deny: set[str],
    untrusted: bool,
    live_trading: bool,
    allow_self_modify: bool,
    fleet_auto_approve: bool = False,
) -> str:
    if tool in deny:
        return "deny"
    if tool == "spawn_instance":
        if untrusted or not fleet_auto_approve:
            return "ask"
        return "allow"
    if tool == "live_order" and not live_trading:
        return "deny"
    if tool in {"modify_source", "install_plugin"} and not allow_self_modify:
        return "deny"
    if mode == "readonly" and tool in MUTATING:
        return "deny"
    if untrusted and tool in PRIVILEGED_TOOLS:
        return "ask"
    if tool in ALWAYS_CONFIRM or tool in {"vault_fill", "browser_fill"}:
        return "ask"
    if tool in allow:
        return "allow"
    if mode == "autonomous":
        return "allow"
    if tool in PRIVILEGED_TOOLS or tool in MUTATING:
        return "ask"
    return "allow"
