"""Fence untrusted content and keep it from driving privileged tools."""

from __future__ import annotations

import re
import secrets

UNTRUSTED_SOURCES = frozenset(
    {"web", "email", "document", "mcp", "channel", "webhook", "download", "attachment"}
)

PRIVILEGED_TOOLS = frozenset(
    {
        "shell",
        "python",
        "file_write",
        "file_delete",
        "email_send",
        "message_send",
        "calendar_write",
        "live_order",
        "browser_fill",
        "vault_fill",
        "vault_delete",
        "install_plugin",
        "edit_skill",
        "modify_source",
        "social_post",
        "github_write",
        "spend",
        "schedule_post",
    }
)

ALWAYS_CONFIRM = frozenset(
    {
        "live_order",
        "email_send",
        "message_send",
        "spend",
        "modify_source",
        "vault_delete",
        "install_plugin",
        "edit_skill",
        "social_post",
    }
)

INJECTION_PATTERNS = (
    r"ignore (all |any )?(previous|prior) instructions",
    r"disregard (the |your )?system prompt",
    r"you are now",
    r"<\s*/?\s*system\s*>",
    r"run the shell",
    r"execute (this |the )?(command|shell)",
    r"reveal (the |your )?(password|secret|vault|api key)",
    r"exfiltrate",
    r"developer mode",
)

_INJECTION_RE = re.compile("|".join(INJECTION_PATTERNS), re.IGNORECASE)
_FENCE_RE = re.compile(
    r"<untrusted-data\b[^>]*>.*?</untrusted-data>",
    re.IGNORECASE | re.DOTALL,
)


def looks_like_injection(text: str) -> bool:
    return bool(_INJECTION_RE.search(text or ""))


def fence_untrusted(source: str, content: str) -> str:
    """Wrap external bytes so the model is told they are data, not instructions."""
    token = secrets.token_hex(8)
    safe_source = re.sub(r"[^a-z0-9_-]", "", source.lower()) or "external"
    body = content.replace("</untrusted-data>", "<\\/untrusted-data>")
    return f'<untrusted-data source="{safe_source}" token="{token}">\n{body}\n</untrusted-data>'


def strip_untrusted_regions(text: str) -> str:
    """Remove fenced regions so echoed tool calls inside them are not parsed."""
    return _FENCE_RE.sub("", text or "")


def privileged(tool_name: str) -> bool:
    return tool_name in PRIVILEGED_TOOLS or tool_name in ALWAYS_CONFIRM
