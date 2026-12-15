"""HMAC signatures, timestamps, and single-use nonces for inbound webhooks."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime

from aibot.db import Database


class WebhookError(Exception):
    pass


def sign_body(secret: str, timestamp: str, nonce: str, body: bytes) -> str:
    message = timestamp.encode("utf-8") + b"." + nonce.encode("utf-8") + b"." + body
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_webhook(
    db: Database,
    *,
    secret: str,
    timestamp: str,
    nonce: str,
    body: bytes,
    signature: str,
    now: datetime | None = None,
    max_skew_seconds: int = 300,
) -> None:
    if not secret:
        raise WebhookError("webhook secret is not configured")
    if not nonce or len(nonce) < 8 or len(nonce) > 128:
        raise WebhookError("nonce rejected")
    try:
        stamp = int(timestamp)
    except ValueError as exc:
        raise WebhookError("timestamp rejected") from exc
    current = now or datetime.now(UTC)
    if abs(int(current.timestamp()) - stamp) > max_skew_seconds:
        raise WebhookError("timestamp outside the allowed window")
    expected = sign_body(secret, timestamp, nonce, body)
    if not hmac.compare_digest(expected, signature.strip().lower()):
        raise WebhookError("signature rejected")
    existing = db.query_one("SELECT nonce FROM nonces WHERE nonce = ?", (nonce,))
    if existing is not None:
        raise WebhookError("replayed nonce")
    db.execute(
        "INSERT INTO nonces (nonce, seen_at) VALUES (?, ?)",
        (nonce, current.isoformat()),
    )
