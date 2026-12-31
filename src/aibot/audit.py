"""Tamper-evident hash-chained audit log. Details are redacted, then encrypted."""

from __future__ import annotations

import json
from typing import Any

from aibot.crypto import AesGcmCipher
from aibot.db import Database
from aibot.redaction import Redactor
from aibot.util import GENESIS_HASH, canonical, iso_now


class AuditLog:
    def __init__(self, db: Database, redactor: Redactor, cipher: AesGcmCipher) -> None:
        self.db = db
        self.redactor = redactor
        self.cipher = cipher

    def record(
        self,
        actor: str,
        action: str,
        target: str = "",
        detail: dict[str, Any] | str | None = None,
    ) -> str:
        if isinstance(detail, str):
            raw = detail
        else:
            raw = json.dumps(detail or {}, sort_keys=True, ensure_ascii=True)
        scrubbed = self.redactor.scrub(raw)
        encrypted = self.cipher.encrypt(scrubbed)
        actor = self.redactor.scrub(actor)
        action = self.redactor.scrub(action)
        target = self.redactor.scrub(target)
        previous = self.latest_hash()
        stamp = iso_now()
        body = canonical(
            {
                "ts": stamp,
                "actor": actor,
                "action": action,
                "target": target,
                "detail": encrypted,
                "prev": previous,
            }
        )
        from aibot.util import sha256_text

        digest = sha256_text(body)
        self.db.execute(
            """
            INSERT INTO audit_log (ts, actor, action, target, detail_enc, prev_hash, hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (stamp, actor, action, target, encrypted, previous, digest),
        )
        return digest

    def latest_hash(self) -> str:
        row = self.db.query_one("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1")
        if row is None:
            return GENESIS_HASH
        return str(row["hash"])

    def verify(self) -> dict[str, Any]:
        from aibot.util import sha256_text

        rows = self.db.query("SELECT * FROM audit_log ORDER BY id ASC")
        previous = GENESIS_HASH
        for row in rows:
            body = canonical(
                {
                    "ts": row["ts"],
                    "actor": row["actor"],
                    "action": row["action"],
                    "target": row["target"],
                    "detail": row["detail_enc"],
                    "prev": row["prev_hash"],
                }
            )
            digest = sha256_text(body)
            if str(row["prev_hash"]) != previous or digest != str(row["hash"]):
                return {"ok": False, "records": len(rows), "broken_at": row["id"]}
            previous = digest
        return {"ok": True, "records": len(rows), "broken_at": None}

    def list_entries(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [self._public(row) for row in rows]

    def get(self, entry_id: int) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM audit_log WHERE id = ?", (entry_id,))
        if row is None:
            return None
        return self._public(row)

    def by_hash(self, digest: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM audit_log WHERE hash = ?", (digest,))
        if row is None:
            return None
        return self._public(row)

    def _public(self, row: dict[str, Any]) -> dict[str, Any]:
        detail = ""
        try:
            detail = self.cipher.decrypt(str(row["detail_enc"]))
        except Exception:
            detail = ""
        return {
            "id": row["id"],
            "ts": row["ts"],
            "actor": row["actor"],
            "action": row["action"],
            "target": row["target"],
            "detail": detail,
            "prev_hash": row["prev_hash"],
            "hash": row["hash"],
        }

    def contains_plaintext(self, needle: str) -> bool:
        """True if the needle survives in stored rows. Used by redaction tests."""
        rows = self.db.query("SELECT detail_enc, actor, action, target FROM audit_log")
        for row in rows:
            blob = json.dumps(row)
            if needle in blob:
                return True
            try:
                if needle in self.cipher.decrypt(str(row["detail_enc"])):
                    return True
            except Exception:
                continue
        return False
