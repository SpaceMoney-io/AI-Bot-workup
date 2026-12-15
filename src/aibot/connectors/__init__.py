"""Pluggable connectors. Secrets live in the vault, not in the repo."""

from aibot.connectors.catalog import ConnectorCatalog

__all__ = ["ConnectorCatalog"]
