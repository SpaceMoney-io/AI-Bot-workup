"""Refuse to listen beyond loopback unless the owner opts in and provides TLS."""

from __future__ import annotations

from pathlib import Path

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class UnsafeBindError(RuntimeError):
    """Raised when a requested bind address would expose the bot."""


def assert_bind_allowed(host: str, expose: bool, tls_cert: str, tls_key: str) -> None:
    normalized = host.strip().lower()
    if normalized in LOOPBACK_HOSTS:
        return
    if not expose:
        raise UnsafeBindError(
            f"Refusing to bind {host}. The web UI stays on 127.0.0.1 unless "
            "AIBOT_EXPOSE=1 is set and a TLS certificate and key are provided."
        )
    if not tls_cert or not tls_key:
        raise UnsafeBindError(
            "Exposing AI-Bot beyond localhost requires AIBOT_TLS_CERT and AIBOT_TLS_KEY."
        )
    cert = Path(tls_cert)
    key = Path(tls_key)
    if not cert.is_file() or not key.is_file():
        raise UnsafeBindError("TLS certificate or key file was not found. Bind refused.")
