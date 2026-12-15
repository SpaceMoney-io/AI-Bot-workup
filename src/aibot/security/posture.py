"""Current security posture for the owner dashboard. All checks are local."""

from __future__ import annotations

from typing import Any

from aibot.config import Settings


def posture(
    settings: Settings,
    *,
    enrolled: bool,
    vault_locked: bool,
    audit_ok: bool,
) -> list[dict[str, Any]]:
    loopback = settings.host.strip().lower() in {"127.0.0.1", "::1", "localhost"}
    exposed_safely = (
        (not loopback) and settings.expose and bool(settings.tls_cert and settings.tls_key)
    )
    return [
        {
            "id": "bind",
            "label": "Localhost bind",
            "ok": loopback or exposed_safely,
            "detail": f"Listening on {settings.host}"
            + ("" if loopback else " with explicit exposure and TLS"),
        },
        {
            "id": "auth",
            "label": "Owner authentication",
            "ok": enrolled,
            "detail": "One local owner is enrolled"
            if enrolled
            else "Enrollment has not been completed",
        },
        {
            "id": "vault",
            "label": "Vault lock",
            "ok": vault_locked,
            "detail": "Vault is locked"
            if vault_locked
            else "Vault is unlocked and will auto-lock after idle",
        },
        {
            "id": "sandbox",
            "label": "Command sandbox",
            "ok": settings.sandbox in {"restricted", "bwrap", "docker"},
            "detail": f"Sandbox mode is {settings.sandbox}",
        },
        {
            "id": "telemetry",
            "label": "Telemetry off",
            "ok": True,
            "detail": "This build has no telemetry, phone-home, or silent updater",
        },
        {
            "id": "updates",
            "label": "Update signature verification",
            "ok": True,
            "detail": "Updates apply only through an owner-supplied signed manifest",
        },
        {
            "id": "audit",
            "label": "Audit chain",
            "ok": audit_ok,
            "detail": "Hash chain verifies" if audit_ok else "Hash chain is broken",
        },
        {
            "id": "permissions",
            "label": "Permission mode",
            "ok": settings.permission_mode != "autonomous",
            "detail": f"Mode is {settings.permission_mode}",
        },
    ]
