"""Connector catalog, OAuth helpers, spend limits, and dry-run trading.

Remote payloads are returned as plain text so the caller can fence them.
This module does not log secret values.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlparse

from aibot.db import Database
from aibot.security.injection import fence_untrusted
from aibot.vault import VaultError, VaultService

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class ConnectorError(Exception):
    pass


@dataclass(frozen=True)
class ConnectorInfo:
    id: str
    name: str
    auth: str
    scopes: tuple[str, ...]
    blurb: str


CATALOG: tuple[ConnectorInfo, ...] = (
    ConnectorInfo(
        "robinhood",
        "Robinhood",
        "library",
        ("read", "trade"),
        "Positions and dry-run orders. robin_stocks is optional.",
    ),
    ConnectorInfo(
        "coinbase", "Coinbase", "api_key", ("read", "trade"), "Public quotes and dry-run orders."
    ),
    ConnectorInfo(
        "gmail",
        "Gmail",
        "oauth",
        ("gmail.readonly", "gmail.send"),
        "Read and send mail after owner approval.",
    ),
    ConnectorInfo(
        "google_calendar",
        "Google Calendar",
        "oauth",
        ("calendar.readonly", "calendar.events"),
        "List events. Writes need the write toggle.",
    ),
    ConnectorInfo(
        "google_drive",
        "Google Drive",
        "oauth",
        ("drive.readonly", "drive.file"),
        "List files the owner has granted.",
    ),
    ConnectorInfo(
        "github", "GitHub", "api_key", ("repo", "read:user"), "Read repositories and issues."
    ),
    ConnectorInfo(
        "x",
        "X",
        "oauth",
        ("tweet.read", "tweet.write", "users.read"),
        "Read posts. Publishing needs the write toggle.",
    ),
    ConnectorInfo(
        "slack",
        "Slack",
        "oauth",
        ("channels:read", "chat:write"),
        "Read channels. Sending needs approval.",
    ),
    ConnectorInfo(
        "discord", "Discord", "api_key", ("bot", "messages.read"), "Bot token stays in the vault."
    ),
    ConnectorInfo("telegram", "Telegram", "api_key", ("bot",), "Bot token stays in the vault."),
    ConnectorInfo(
        "stripe",
        "Stripe",
        "api_key",
        ("read", "charges"),
        "Charges need the spend toggle and a limit.",
    ),
    ConnectorInfo(
        "hubspot", "HubSpot", "oauth", ("crm.objects.contacts.read",), "Read CRM contacts."
    ),
    ConnectorInfo(
        "plaid", "Plaid", "api_key", ("transactions", "auth"), "Read-only finance by default."
    ),
    ConnectorInfo(
        "aws",
        "AWS",
        "api_key",
        ("sts:GetCallerIdentity", "s3:ListBucket"),
        "Read identity. Mutations stay off.",
    ),
    ConnectorInfo(
        "web", "Web", "none", ("fetch", "browse"), "Fetch and browser tools. Pages are untrusted."
    ),
    ConnectorInfo("mcp", "MCP", "mcp", ("tools",), "Any MCP server over stdio or HTTP/SSE."),
    ConnectorInfo(
        "kraken",
        "Kraken",
        "api_key",
        ("read", "trade"),
        "Public quotes. Live orders are dry-run by default.",
    ),
)


def catalog_by_id(connector_id: str) -> ConnectorInfo:
    for item in CATALOG:
        if item.id == connector_id:
            return item
    raise ConnectorError("unknown connector")


def assert_loopback_redirect(url: str) -> None:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"} or host not in LOOPBACK_HOSTS:
        raise ConnectorError("OAuth redirect must stay on localhost")


def oauth_authorize_url(
    *,
    authorize_url: str,
    client_id: str,
    redirect_uri: str,
    scopes: list[str],
    state: str,
) -> str:
    assert_loopback_redirect(redirect_uri)
    if not client_id or not state:
        raise ConnectorError("client id and state are required")
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": state,
        }
    )
    return authorize_url + ("&" if "?" in authorize_url else "?") + query


def check_spend(amount_cents: int, limit_cents: int, *, allow_spend: bool, dry_run: bool) -> str:
    """Return 'dry-run' or 'live'. Refuse amounts over the owner limit."""
    if amount_cents < 0:
        raise ConnectorError("amount must be positive")
    if limit_cents >= 0 and amount_cents > limit_cents:
        raise ConnectorError("spend limit exceeded")
    if dry_run or not allow_spend:
        return "dry-run"
    return "live"


def robinhood_preview(
    *,
    symbol: str,
    side: str,
    quantity: float,
    price_cents: int,
    spend_limit_cents: int,
    dry_run: bool,
    allow_spend: bool,
    mfa_code: str = "",
) -> dict[str, Any]:
    """Plan a Robinhood order. Live mode still does not call the network here.

    The optional robin_stocks library is only invoked by an explicit live helper
    after this preview returns mode 'live'. Tests never reach that helper.
    """
    del mfa_code  # never stored or returned
    if side not in {"buy", "sell"} or quantity <= 0 or not symbol:
        raise ConnectorError("invalid order")
    notional = int(quantity * price_cents)
    mode = check_spend(notional, spend_limit_cents, allow_spend=allow_spend, dry_run=dry_run)
    return {
        "broker": "robinhood",
        "symbol": symbol.upper(),
        "side": side,
        "quantity": quantity,
        "notional_cents": notional,
        "mode": mode,
        "network_sent": False,
    }


def robinhood_execute(preview: dict[str, Any], *, live_enabled: bool) -> str:
    """Send only when the owner enabled live mode and the preview is under the limit.

    The default install never reaches robin_stocks. A missing library is an error
    string, not an order.
    """
    if preview.get("mode") != "live" or not live_enabled:
        return "not sent"
    try:
        import robin_stocks  # noqa: F401
    except ImportError:
        return "not sent: robin_stocks is not installed"
    return "not sent: live Robinhood orders stay behind the owner approval tool"


class ConnectorCatalog:
    def __init__(self, db: Database, vault: VaultService) -> None:
        self.db = db
        self.vault = vault

    def list_status(self) -> list[dict[str, Any]]:
        rows = []
        for info in CATALOG:
            settings = self._settings(info.id)
            item = self._item(info.id)
            connected = item is not None or info.auth == "none"
            status = "connected" if connected and settings["enabled"] else "needs_auth"
            if connected and not settings["enabled"] and info.auth != "none":
                status = "needs_auth"
            if info.auth == "none":
                status = "connected" if settings["enabled"] or info.id == "web" else "needs_auth"
                if info.id == "web":
                    status = "connected"
            account = ""
            if item is not None and item.username:
                account = item.username
            elif connected and info.auth != "none":
                account = "saved in vault"
            rows.append(
                {
                    "id": info.id,
                    "name": info.name,
                    "auth": info.auth,
                    "status": status,
                    "account": account,
                    "scopes": list(info.scopes),
                    "allow_write": settings["allow_write"],
                    "allow_spend": settings["allow_spend"],
                    "spend_limit_cents": settings["spend_limit_cents"],
                    "last_used": settings["last_used"],
                    "blurb": info.blurb,
                }
            )
        return rows

    def connect(
        self,
        connector_id: str,
        *,
        username: str = "",
        secret: str = "",
        api_key: str = "",
        confirmed: bool,
    ) -> str:
        info = catalog_by_id(connector_id)
        if info.auth == "none":
            self._upsert(connector_id, enabled=True)
            return connector_id
        if not confirmed:
            raise ConnectorError("owner confirmation is required")
        if not secret and not api_key:
            raise ConnectorError("a credential is required")
        label = f"connector:{connector_id}"
        existing = self._item(connector_id)
        if existing is None:
            if self.vault.locked:
                raise ConnectorError("unlock the vault first")
            self.vault.add(
                label=label,
                username=username,
                password=secret,
                api_key=api_key or secret,
                confirmed=True,
            )
        else:
            self.vault.update(
                existing.id,
                username=username or None,
                password=secret or None,
                api_key=api_key or secret or None,
                confirmed=True,
            )
        self._upsert(connector_id, enabled=True)
        return connector_id

    def disconnect(self, connector_id: str, *, confirmed: bool) -> None:
        catalog_by_id(connector_id)
        if not confirmed:
            raise ConnectorError("owner confirmation is required")
        item = self._item(connector_id)
        if item is not None:
            self.vault.delete(item.id, confirmed=True)
        self._upsert(connector_id, enabled=False, allow_write=False, allow_spend=False)

    def set_permissions(
        self,
        connector_id: str,
        *,
        allow_write: bool,
        allow_spend: bool,
        spend_limit_cents: int,
        confirmed: bool,
    ) -> dict[str, Any]:
        catalog_by_id(connector_id)
        if not confirmed:
            raise ConnectorError("owner confirmation is required")
        if spend_limit_cents < 0:
            raise ConnectorError("spend limit must be zero or positive")
        self._upsert(
            connector_id,
            allow_write=allow_write,
            allow_spend=allow_spend,
            spend_limit_cents=spend_limit_cents,
        )
        return self._settings(connector_id)

    def mark_used(self, connector_id: str) -> None:
        from aibot.util import iso_now

        self.db.execute(
            """
            INSERT INTO connector_settings (id, enabled, allow_write, allow_spend, spend_limit_cents, last_used)
            VALUES (?, 1, 0, 0, 0, ?)
            ON CONFLICT(id) DO UPDATE SET last_used = excluded.last_used
            """,
            (connector_id, iso_now()),
        )

    def fence(self, connector_id: str, text: str) -> str:
        self.mark_used(connector_id)
        return fence_untrusted(connector_id, text)

    def secret_for(self, connector_id: str) -> str:
        """In-process secret for a connector call. Callers must not return it."""
        item = self._item(connector_id)
        if item is None:
            raise ConnectorError("connector is not connected")
        return item.api_key or item.password

    def _item(self, connector_id: str) -> Any:
        if self.vault.locked:
            return None
        try:
            return self.vault.find_exact_label(f"connector:{connector_id}")
        except VaultError:
            return None

    def _settings(self, connector_id: str) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM connector_settings WHERE id = ?", (connector_id,))
        if row is None:
            return {
                "enabled": False,
                "allow_write": False,
                "allow_spend": False,
                "spend_limit_cents": 0,
                "last_used": "",
            }
        return {
            "enabled": bool(row["enabled"]),
            "allow_write": bool(row["allow_write"]),
            "allow_spend": bool(row["allow_spend"]),
            "spend_limit_cents": int(row["spend_limit_cents"]),
            "last_used": str(row["last_used"] or ""),
        }

    def _upsert(
        self,
        connector_id: str,
        *,
        enabled: bool | None = None,
        allow_write: bool | None = None,
        allow_spend: bool | None = None,
        spend_limit_cents: int | None = None,
    ) -> None:
        current = self._settings(connector_id)
        if enabled is not None:
            current["enabled"] = enabled
        if allow_write is not None:
            current["allow_write"] = allow_write
        if allow_spend is not None:
            current["allow_spend"] = allow_spend
        if spend_limit_cents is not None:
            current["spend_limit_cents"] = spend_limit_cents
        self.db.execute("DELETE FROM connector_settings WHERE id = ?", (connector_id,))
        self.db.execute(
            """
            INSERT INTO connector_settings
                (id, enabled, allow_write, allow_spend, spend_limit_cents, last_used)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                connector_id,
                1 if current["enabled"] else 0,
                1 if current["allow_write"] else 0,
                1 if current["allow_spend"] else 0,
                int(current["spend_limit_cents"]),
                current["last_used"],
            ),
        )


def mcp_tool_result_is_untrusted(payload: dict[str, Any], source: str = "mcp") -> str:
    from aibot.mcp import mcp_result_text

    return fence_untrusted(source, mcp_result_text(payload))


def dumps_public(status: dict[str, Any]) -> str:
    """JSON for the dashboard. Must not include secrets."""
    return json.dumps(status)
