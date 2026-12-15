"""Encrypted credential vault. Secrets stay in process memory and never return to the model."""

from __future__ import annotations

import json
import secrets
import string
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aibot.config import Settings
from aibot.crypto import (
    VAULT_AAD,
    CryptoError,
    aes_decrypt,
    aes_encrypt,
    b64d,
    b64e,
    derive_key,
)
from aibot.redaction import Redactor


class VaultError(Exception):
    pass


@dataclass
class VaultItem:
    id: str
    label: str
    username: str
    password: str = ""
    api_key: str = ""
    totp_seed: str = ""
    notes: str = ""
    url: str = ""

    def secret_values(self) -> list[str]:
        return [self.password, self.api_key, self.totp_seed, self.notes]

    def meta(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "username": self.username,
            "url": self.url,
            "has_password": bool(self.password),
            "has_api_key": bool(self.api_key),
            "has_totp": bool(self.totp_seed),
            "has_notes": bool(self.notes),
        }


def generate_password(length: int = 20, symbols: bool = True) -> str:
    if length < 12 or length > 128:
        raise VaultError("password length must be between 12 and 128")
    parts = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        parts.append("!@#$%^&*()-_=+")
    rng = secrets.SystemRandom()
    chars = [rng.choice(part) for part in parts]
    pool = "".join(parts)
    chars.extend(rng.choice(pool) for _ in range(length - len(chars)))
    rng.shuffle(chars)
    return "".join(chars)


class VaultService:
    def __init__(self, path: Path, redactor: Redactor, settings: Settings) -> None:
        self.path = path
        self.redactor = redactor
        self.settings = settings
        self._key: bytes | None = None
        self._items: list[VaultItem] = []
        self._last_used = 0.0

    @property
    def locked(self) -> bool:
        return self._key is None

    def exists(self) -> bool:
        return self.path.is_file()

    def initialize(self, passphrase: str) -> None:
        if self.path.exists():
            raise VaultError("vault already exists")
        self._items = []
        self._write(passphrase, os_random_key=True)

    def _write(self, passphrase: str, os_random_key: bool = False) -> None:
        key = secrets.token_bytes(32) if os_random_key or self._key is None else self._key
        payload = json.dumps([item.__dict__ for item in self._items]).encode("utf-8")
        salt = secrets.token_bytes(16)
        kek = derive_key(
            passphrase,
            salt,
            self.settings.argon_memory_kib,
            self.settings.argon_time_cost,
        )
        nonce, ciphertext = aes_encrypt(key, payload, VAULT_AAD)
        # The vault key itself is wrapped by the passphrase so lock() can drop it.
        wrap_nonce, wrapped = aes_encrypt(kek, key, b"aibot-vault-key")
        document = {
            "v": 1,
            "kdf": "argon2id",
            "memory": self.settings.argon_memory_kib,
            "time": self.settings.argon_time_cost,
            "salt": b64e(salt),
            "key_nonce": b64e(wrap_nonce),
            "key_ct": b64e(wrapped),
            "nonce": b64e(nonce),
            "ct": b64e(ciphertext),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(document), encoding="utf-8")
        self.path.chmod(0o600)
        self._key = key
        self._last_used = time.time()
        self._register()

    def unlock(self, passphrase: str) -> None:
        if not self.path.is_file():
            raise VaultError("vault does not exist")
        document = json.loads(self.path.read_text(encoding="utf-8"))
        try:
            kek = derive_key(
                passphrase,
                b64d(str(document["salt"])),
                int(document["memory"]),
                int(document["time"]),
            )
            key = aes_decrypt(
                kek,
                b64d(str(document["key_nonce"])),
                b64d(str(document["key_ct"])),
                b"aibot-vault-key",
            )
            raw = aes_decrypt(
                key, b64d(str(document["nonce"])), b64d(str(document["ct"])), VAULT_AAD
            )
        except (CryptoError, KeyError, ValueError) as exc:
            raise VaultError("vault unlock failed") from exc
        loaded = json.loads(raw.decode("utf-8"))
        self._items = [VaultItem(**item) for item in loaded]
        self._key = key
        self._last_used = time.time()
        self._register()
        if self.settings.vault_use_keychain:
            self._keychain_store(passphrase)

    def lock(self) -> None:
        self._key = None
        self._items = []
        self.redactor.clear_group("vault")
        self._last_used = 0.0

    def touch(self) -> None:
        if not self.locked:
            self._last_used = time.time()

    def maybe_autolock(self) -> bool:
        if self.locked or self._last_used <= 0:
            return False
        idle = time.time() - self._last_used
        if idle >= self.settings.idle_lock_minutes * 60:
            self.lock()
            return True
        return False

    def _register(self) -> None:
        self.redactor.clear_group("vault")
        for item in self._items:
            for secret in item.secret_values():
                self.redactor.add(secret, "vault")

    def _require(self, confirmed: bool) -> None:
        if self.locked:
            raise VaultError("vault is locked")
        if not confirmed:
            raise VaultError("owner confirmation is required")
        self.touch()

    def _persist(self) -> None:
        if self._key is None:
            raise VaultError("vault is locked")
        document = json.loads(self.path.read_text(encoding="utf-8"))
        payload = json.dumps([item.__dict__ for item in self._items]).encode("utf-8")
        nonce, ciphertext = aes_encrypt(self._key, payload, VAULT_AAD)
        document["nonce"] = b64e(nonce)
        document["ct"] = b64e(ciphertext)
        self.path.write_text(json.dumps(document), encoding="utf-8")
        self.path.chmod(0o600)
        self._register()

    def list_meta(self) -> list[dict[str, Any]]:
        if self.locked:
            raise VaultError("vault is locked")
        self.touch()
        return [item.meta() for item in self._items]

    def add(
        self,
        *,
        label: str,
        username: str = "",
        password: str = "",
        api_key: str = "",
        totp_seed: str = "",
        notes: str = "",
        url: str = "",
        confirmed: bool,
    ) -> str:
        self._require(confirmed)
        item = VaultItem(
            id=uuid.uuid4().hex,
            label=label.strip()[:120],
            username=username[:200],
            password=password,
            api_key=api_key,
            totp_seed=totp_seed,
            notes=notes,
            url=url[:300],
        )
        if not item.label:
            raise VaultError("label is required")
        self._items.append(item)
        self._persist()
        return item.id

    def update(
        self,
        item_id: str,
        *,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
        totp_seed: str | None = None,
        notes: str | None = None,
        url: str | None = None,
        confirmed: bool,
    ) -> None:
        self._require(confirmed)
        item = self._find(item_id)
        if username is not None:
            item.username = username[:200]
        if password is not None:
            item.password = password
        if api_key is not None:
            item.api_key = api_key
        if totp_seed is not None:
            item.totp_seed = totp_seed
        if notes is not None:
            item.notes = notes
        if url is not None:
            item.url = url[:300]
        self._persist()

    def rotate_password(self, item_id: str, *, confirmed: bool) -> str:
        self._require(confirmed)
        item = self._find(item_id)
        fresh = generate_password()
        item.password = fresh
        self._persist()
        return fresh

    def find_exact_label(self, label: str) -> VaultItem | None:
        if self.locked:
            raise VaultError("vault is locked")
        for item in self._items:
            if item.label == label:
                return item
        return None

    def _find(self, item_id: str) -> VaultItem:
        for item in self._items:
            if item.id == item_id:
                return item
        raise VaultError("item not found")

    def delete(self, item_id: str, confirmed: bool) -> None:
        self._require(confirmed)
        before = len(self._items)
        self._items = [item for item in self._items if item.id != item_id]
        if len(self._items) == before:
            raise VaultError("item not found")
        self._persist()

    def get_for_use(self, item_id: str) -> VaultItem:
        """Return an item for in-process use. Callers must not place secrets in tool output."""
        if self.locked:
            raise VaultError("vault is locked")
        self.touch()
        for item in self._items:
            if item.id == item_id:
                return item
        raise VaultError("item not found")

    def find_label(self, query: str) -> list[dict[str, Any]]:
        if self.locked:
            raise VaultError("vault is locked")
        needle = query.lower()
        return [
            item.meta()
            for item in self._items
            if needle in item.label.lower() or needle in item.username.lower()
        ]

    def export_encrypted(self, passphrase: str, confirmed: bool) -> str:
        self._require(confirmed)
        payload = json.dumps([item.__dict__ for item in self._items]).encode("utf-8")
        salt = secrets.token_bytes(16)
        key = derive_key(
            passphrase, salt, self.settings.argon_memory_kib, self.settings.argon_time_cost
        )
        nonce, ciphertext = aes_encrypt(key, payload, b"aibot-vault-export")
        return json.dumps(
            {"v": 1, "salt": b64e(salt), "nonce": b64e(nonce), "ct": b64e(ciphertext)}
        )

    def import_encrypted(self, blob: str, passphrase: str, confirmed: bool) -> int:
        self._require(confirmed)
        document = json.loads(blob)
        key = derive_key(
            passphrase,
            b64d(str(document["salt"])),
            self.settings.argon_memory_kib,
            self.settings.argon_time_cost,
        )
        try:
            raw = aes_decrypt(
                key, b64d(str(document["nonce"])), b64d(str(document["ct"])), b"aibot-vault-export"
            )
        except CryptoError as exc:
            raise VaultError("import failed") from exc
        incoming = [VaultItem(**item) for item in json.loads(raw.decode("utf-8"))]
        known = {item.id for item in self._items}
        added = 0
        for item in incoming:
            if item.id not in known:
                self._items.append(item)
                added += 1
        self._persist()
        return added

    def try_keychain_unlock(self) -> bool:
        if not self.settings.vault_use_keychain or not self.path.is_file():
            return False
        try:
            import keyring
        except ImportError:
            return False
        stored = keyring.get_password("aibot", "vault-passphrase")
        if not stored:
            return False
        self.unlock(stored)
        return True

    def _keychain_store(self, passphrase: str) -> None:
        try:
            import keyring
        except ImportError:
            return
        keyring.set_password("aibot", "vault-passphrase", passphrase)
