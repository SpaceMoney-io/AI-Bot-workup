"""Encrypted profile, facts, journal, documents, and local hash embeddings."""

from __future__ import annotations

import hashlib
import math
import re
import uuid
from typing import Any

from aibot.crypto import AesGcmCipher
from aibot.db import Database
from aibot.redaction import Redactor
from aibot.util import iso_now


def embed(text: str, dims: int = 128) -> list[float]:
    vector = [0.0] * dims
    for token in re.findall(r"[a-z0-9]+", text.lower()):
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        index = int.from_bytes(digest[:4], "little") % dims
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        vector[index] += sign
    norm = math.sqrt(sum(value * value for value in vector)) or 1.0
    return [value / norm for value in vector]


def cosine(left: list[float], right: list[float]) -> float:
    return sum(a * b for a, b in zip(left, right, strict=False))


class MemoryStore:
    def __init__(self, db: Database, cipher: AesGcmCipher, redactor: Redactor) -> None:
        self.db = db
        self.cipher = cipher
        self.redactor = redactor

    def _enc(self, text: str) -> str:
        return self.cipher.encrypt(self.redactor.scrub(text))

    def _dec(self, blob: str) -> str:
        return self.cipher.decrypt(blob)

    def ensure_conversation(self, conversation_id: str, title: str) -> None:
        title = self.redactor.scrub(title)
        existing = self.db.query_one(
            "SELECT id FROM conversations WHERE id = ?", (conversation_id,)
        )
        if existing is None:
            now = iso_now()
            self.db.execute(
                "INSERT INTO conversations (id, title, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (conversation_id, title[:80] or "Chat", now, now),
            )

    def add_message(self, conversation_id: str, role: str, content: str, trust: str) -> None:
        self.db.execute(
            """
            INSERT INTO messages (conversation_id, role, content_enc, trust, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (conversation_id, role, self._enc(content), trust, iso_now()),
        )
        self.db.execute(
            "UPDATE conversations SET updated_at = ? WHERE id = ?",
            (iso_now(), conversation_id),
        )

    def messages(self, conversation_id: str) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT role, content_enc, trust, created_at FROM messages WHERE conversation_id = ? ORDER BY id ASC",
            (conversation_id,),
        )
        return [
            {
                "role": row["role"],
                "content": self._dec(str(row["content_enc"])),
                "trust": row["trust"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def list_conversations(self) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, title, created_at, updated_at FROM conversations ORDER BY updated_at DESC"
        )

    def delete_conversation(self, conversation_id: str) -> None:
        self.db.execute("DELETE FROM messages WHERE conversation_id = ?", (conversation_id,))
        self.db.execute("DELETE FROM conversations WHERE id = ?", (conversation_id,))

    def set_profile(self, key: str, value: str) -> str | None:
        scrubbed = self.redactor.scrub(value)
        if scrubbed != value:
            return "That value contains a vault secret and was not stored."
        self.db.execute(
            """
            INSERT INTO profile (key, value_enc, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at
            """,
            (key[:80], self.cipher.encrypt(scrubbed), iso_now()),
        )
        return None

    def profile(self) -> dict[str, str]:
        rows = self.db.query("SELECT key, value_enc FROM profile ORDER BY key")
        return {str(row["key"]): self._dec(str(row["value_enc"])) for row in rows}

    def add_fact(self, text: str, source: str = "user") -> str | None:
        scrubbed = self.redactor.scrub(text)
        if scrubbed != text:
            return "Refused to store a fact that contains a vault secret."
        self.db.execute(
            "INSERT INTO facts (text_enc, source, created_at) VALUES (?, ?, ?)",
            (self.cipher.encrypt(scrubbed), source[:80], iso_now()),
        )
        return None

    def add_journal(self, body: str) -> None:
        self.db.execute(
            "INSERT INTO journal (body_enc, created_at) VALUES (?, ?)",
            (self._enc(body), iso_now()),
        )

    def add_document(self, title: str, content: str) -> None:
        self.db.execute(
            "INSERT INTO documents (title, content_enc, created_at) VALUES (?, ?, ?)",
            (title[:160], self._enc(content), iso_now()),
        )

    def search(self, query: str, limit: int = 8) -> list[dict[str, Any]]:
        needle = embed(query)
        candidates: list[tuple[float, dict[str, Any]]] = []
        for row in self.db.query("SELECT id, text_enc, source FROM facts"):
            text = self._dec(str(row["text_enc"]))
            candidates.append(
                (
                    cosine(needle, embed(text)),
                    {"kind": "fact", "id": row["id"], "text": text, "source": row["source"]},
                )
            )
        for row in self.db.query("SELECT id, body_enc FROM journal"):
            text = self._dec(str(row["body_enc"]))
            candidates.append(
                (cosine(needle, embed(text)), {"kind": "journal", "id": row["id"], "text": text})
            )
        for row in self.db.query("SELECT id, title, content_enc FROM documents"):
            text = self._dec(str(row["content_enc"]))
            candidates.append(
                (
                    cosine(needle, embed(text)),
                    {
                        "kind": "document",
                        "id": row["id"],
                        "title": row["title"],
                        "text": text[:800],
                    },
                )
            )
        for key, value in self.profile().items():
            text = f"{key}: {value}"
            candidates.append((cosine(needle, embed(text)), {"kind": "profile", "text": text}))
        candidates.sort(key=lambda item: item[0], reverse=True)
        results = []
        for score, item in candidates[:limit]:
            item = dict(item)
            item["score"] = round(score, 4)
            results.append(item)
        return results

    def new_conversation(self, title: str) -> str:
        conversation_id = uuid.uuid4().hex
        self.ensure_conversation(conversation_id, title)
        return conversation_id
