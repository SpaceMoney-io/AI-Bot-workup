"""Passphrase hashing, AES-256-GCM, and Argon2id key derivation."""

from __future__ import annotations

import base64
import os
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FIELD_AAD = b"aibot-field-v1"
WRAP_AAD = b"aibot-wrap-v1"
VAULT_AAD = b"aibot-vault-v1"
QUARANTINE_AAD = b"aibot-quarantine-v1"


class CryptoError(Exception):
    """Raised when a key is missing or a ciphertext does not authenticate."""


def hasher_for(memory_kib: int, time_cost: int) -> PasswordHasher:
    return PasswordHasher(
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=1,
        hash_len=32,
        salt_len=16,
    )


def hash_passphrase(passphrase: str, memory_kib: int, time_cost: int) -> str:
    return hasher_for(memory_kib, time_cost).hash(passphrase)


def verify_passphrase(passphrase: str, encoded: str, memory_kib: int, time_cost: int) -> bool:
    try:
        return hasher_for(memory_kib, time_cost).verify(encoded, passphrase)
    except (VerifyMismatchError, VerificationError):
        return False


def derive_key(passphrase: str, salt: bytes, memory_kib: int, time_cost: int) -> bytes:
    if len(salt) < 16:
        raise CryptoError("salt too short")
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
    )


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:  # cryptography raises InvalidTag
        raise CryptoError("decryption failed") from exc


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


class AesGcmCipher:
    """Field cipher. Lock drops the key from the object."""

    def __init__(self, key: bytes | None = None, aad: bytes = FIELD_AAD) -> None:
        self._key = key
        self._aad = aad

    @property
    def unlocked(self) -> bool:
        return self._key is not None

    def unlock(self, key: bytes) -> None:
        if len(key) != 32:
            raise CryptoError("expected a 256-bit key")
        self._key = key

    def lock(self) -> None:
        self._key = None

    def encrypt(self, text: str) -> str:
        if self._key is None:
            raise CryptoError("cipher is locked")
        nonce, ciphertext = aes_encrypt(self._key, text.encode("utf-8"), self._aad)
        return "enc:v1:" + b64e(nonce + ciphertext)

    def decrypt(self, blob: str) -> str:
        if self._key is None:
            raise CryptoError("cipher is locked")
        if not blob.startswith("enc:v1:"):
            raise CryptoError("unknown ciphertext")
        raw = b64d(blob[len("enc:v1:") :])
        if len(raw) < 13:
            raise CryptoError("ciphertext truncated")
        plaintext = aes_decrypt(self._key, raw[:12], raw[12:], self._aad)
        return plaintext.decode("utf-8")

    def encrypt_bytes(self, data: bytes) -> bytes:
        if self._key is None:
            raise CryptoError("cipher is locked")
        nonce, ciphertext = aes_encrypt(self._key, data, self._aad)
        return nonce + ciphertext

    def decrypt_bytes(self, blob: bytes) -> bytes:
        if self._key is None:
            raise CryptoError("cipher is locked")
        if len(blob) < 13:
            raise CryptoError("ciphertext truncated")
        return aes_decrypt(self._key, blob[:12], blob[12:], self._aad)


def load_or_create_key(path: Path) -> bytes:
    """Local process key for the audit log and quarantine. Mode 0600, not a backdoor."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise CryptoError(f"invalid key file: {path.name}")
        return key
    key = os.urandom(32)
    path.write_bytes(key)
    path.chmod(0o600)
    return key


def wrap_data_key(
    passphrase: str, data_key: bytes, memory_kib: int, time_cost: int
) -> tuple[bytes, bytes, bytes]:
    salt = os.urandom(16)
    kek = derive_key(passphrase, salt, memory_kib, time_cost)
    nonce, ciphertext = aes_encrypt(kek, data_key, WRAP_AAD)
    return salt, nonce, ciphertext


def unwrap_data_key(
    passphrase: str,
    salt: bytes,
    nonce: bytes,
    ciphertext: bytes,
    memory_kib: int,
    time_cost: int,
) -> bytes:
    kek = derive_key(passphrase, salt, memory_kib, time_cost)
    return aes_decrypt(kek, nonce, ciphertext, WRAP_AAD)
