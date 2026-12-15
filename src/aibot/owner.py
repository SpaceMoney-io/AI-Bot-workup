"""Single-owner enrollment, sessions, TOTP, and local passkeys."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

from aibot.audit import AuditLog
from aibot.config import Settings
from aibot.crypto import (
    AesGcmCipher,
    aes_decrypt,
    aes_encrypt,
    hash_passphrase,
    unwrap_data_key,
    verify_passphrase,
    wrap_data_key,
)
from aibot.db import Database
from aibot.util import iso_now, sha256_text, utcnow

COMMON_PASSPHRASES = {
    "passwordpassword",
    "correcthorse",
    "changemeplease",
    "letmeinplease",
    "123456789012",
    "qwertyuiopas",
}

TOTP_AAD = b"aibot-totp-v1"
SIGN_AAD = b"aibot-sign-v1"


class OwnerError(Exception):
    pass


@dataclass
class AuthSession:
    token: str
    csrf: str
    expires_at: str


def validate_passphrase(passphrase: str) -> None:
    if len(passphrase) < 12:
        raise OwnerError("passphrase must be at least 12 characters")
    if passphrase.lower() in COMMON_PASSPHRASES:
        raise OwnerError("passphrase is too common")


def normalize_totp_secret(secret: str) -> str:
    padded = secret.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    return padded


def totp_code(secret: str, when: int | None = None, digits: int = 6, step: int = 30) -> str:
    key = base64.b32decode(normalize_totp_secret(secret), casefold=True)
    moment = int(time.time()) if when is None else int(when)
    counter = (moment // step).to_bytes(8, "big")
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def totp_verify(secret: str, code: str, when: int | None = None, window: int = 1) -> bool:
    moment = int(time.time()) if when is None else int(when)
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit():
        return False
    for offset in range(-window, window + 1):
        expected = totp_code(secret, moment + offset * 30)
        if hmac.compare_digest(expected, cleaned):
            return True
    return False


def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _b64url_decode(value: str) -> bytes:
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def new_signing_keypair() -> tuple[bytes, str]:
    key = ed25519.Ed25519PrivateKey.generate()
    seed = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public = (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    return seed, public


def sign_bytes(seed: bytes, payload: bytes) -> str:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    return base64.b64encode(key.sign(payload)).decode("ascii")


def verify_owner_signature(public_pem: str, payload: bytes, signature_b64: str) -> bool:
    try:
        loaded = serialization.load_pem_public_key(public_pem.encode("ascii"))
        if not isinstance(loaded, ed25519.Ed25519PublicKey):
            return False
        loaded.verify(base64.b64decode(signature_b64), payload)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_passkey_assertion(
    *,
    public_key_pem: str,
    authenticator_data: bytes,
    client_data_json: bytes,
    signature: bytes,
    challenge: bytes,
    rp_id: str,
    sign_count: int,
) -> int:
    """Verify a WebAuthn assertion signed by a P-256 passkey."""
    client = json.loads(client_data_json.decode("utf-8"))
    if client.get("type") != "webauthn.get":
        raise OwnerError("unexpected passkey type")
    if _b64url_decode(str(client.get("challenge", ""))) != challenge:
        raise OwnerError("passkey challenge mismatch")
    if len(authenticator_data) < 37:
        raise OwnerError("authenticator data is truncated")
    if authenticator_data[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise OwnerError("passkey rp id mismatch")
    if not authenticator_data[32] & 0x01:
        raise OwnerError("passkey user presence flag missing")
    new_count = int.from_bytes(authenticator_data[33:37], "big")
    if sign_count and new_count and new_count <= sign_count:
        raise OwnerError("passkey sign count did not advance")
    signed = authenticator_data + hashlib.sha256(client_data_json).digest()
    public_key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise OwnerError("passkey must be P-256")
    try:
        public_key.verify(signature, signed, ec.ECDSA(SHA256()))
    except InvalidSignature as exc:
        raise OwnerError("passkey signature rejected") from exc
    return new_count


class OwnerService:
    def __init__(
        self, db: Database, settings: Settings, cipher: AesGcmCipher, audit: AuditLog
    ) -> None:
        self.db = db
        self.settings = settings
        self.cipher = cipher
        self.audit = audit
        self.signing_seed: bytes | None = None
        self._challenges: dict[str, tuple[float, bytes]] = {}

    def status(self) -> dict[str, Any]:
        row = self._row()
        if row is None:
            return {"enrolled": False}
        return {
            "enrolled": True,
            "display_name": row["display_name"],
            "totp_enabled": bool(row["totp_enabled"]),
            "passkey_enabled": bool(row["passkey_credential_id"]),
            "telegram_bound": bool(row["telegram_id"]),
            "discord_bound": bool(row["discord_id"]),
            "slack_bound": bool(row["slack_id"]),
            "email_bound": bool(row["email"]),
        }

    def enroll(
        self,
        *,
        display_name: str,
        passphrase: str,
        enable_totp: bool = False,
        telegram_id: str = "",
        discord_id: str = "",
        slack_id: str = "",
        email: str = "",
    ) -> dict[str, Any]:
        if self._row() is not None:
            raise OwnerError("this install already has an owner")
        name = display_name.strip()
        if not name or len(name) > 80:
            raise OwnerError("display name is required")
        validate_passphrase(passphrase)
        memory = self.settings.argon_memory_kib
        time_cost = self.settings.argon_time_cost
        passphrase_hash = hash_passphrase(passphrase, memory, time_cost)
        data_key = os.urandom(32)
        salt, wrap_nonce, wrapped = wrap_data_key(passphrase, data_key, memory, time_cost)
        seed, public_pem = new_signing_keypair()
        sign_nonce, sign_ct = aes_encrypt(data_key, seed, SIGN_AAD)
        totp_secret = ""
        totp_nonce = b""
        totp_ct = b""
        if enable_totp:
            totp_secret = new_totp_secret()
            totp_nonce, totp_ct = aes_encrypt(data_key, totp_secret.encode("utf-8"), TOTP_AAD)
        self.db.execute(
            """
            INSERT INTO owner (
                id, display_name, passphrase_hash, kdf_salt, wrap_nonce, wrapped_data_key,
                argon_memory, argon_time, totp_enabled, totp_ciphertext, totp_nonce,
                signing_public_pem, signing_secret_ciphertext, signing_secret_nonce,
                telegram_id, discord_id, slack_id, email, created_at
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name,
                passphrase_hash,
                salt,
                wrap_nonce,
                wrapped,
                memory,
                time_cost,
                1 if enable_totp else 0,
                totp_ct or None,
                totp_nonce or None,
                public_pem,
                sign_ct,
                sign_nonce,
                telegram_id.strip(),
                discord_id.strip(),
                slack_id.strip(),
                email.strip().lower(),
                iso_now(),
            ),
        )
        self.cipher.unlock(data_key)
        self.signing_seed = seed
        self.audit.record("owner", "enroll", name, {"totp": enable_totp})
        result: dict[str, Any] = {
            "enrolled": True,
            "display_name": name,
            "totp_enabled": enable_totp,
        }
        if totp_secret:
            # Returned once so the owner can store it in an authenticator. Not written to the audit log.
            result["totp_secret"] = totp_secret
        return result

    def login(self, passphrase: str, totp_code_value: str = "") -> AuthSession:
        row = self._row()
        if row is None:
            raise OwnerError("authentication failed")
        memory = int(row["argon_memory"])
        time_cost = int(row["argon_time"])
        if not verify_passphrase(passphrase, str(row["passphrase_hash"]), memory, time_cost):
            raise OwnerError("authentication failed")
        try:
            data_key = unwrap_data_key(
                passphrase,
                bytes(row["kdf_salt"]),
                bytes(row["wrap_nonce"]),
                bytes(row["wrapped_data_key"]),
                memory,
                time_cost,
            )
        except Exception as exc:
            raise OwnerError("authentication failed") from exc
        if row["totp_enabled"]:
            if not row["totp_ciphertext"] or not row["totp_nonce"]:
                raise OwnerError("authentication failed")
            secret = aes_decrypt(
                data_key, bytes(row["totp_nonce"]), bytes(row["totp_ciphertext"]), TOTP_AAD
            ).decode("utf-8")
            if not totp_verify(secret, totp_code_value):
                raise OwnerError("authentication failed")
        seed = aes_decrypt(
            data_key,
            bytes(row["signing_secret_nonce"]),
            bytes(row["signing_secret_ciphertext"]),
            SIGN_AAD,
        )
        self.cipher.unlock(data_key)
        self.signing_seed = seed
        session = self._new_session()
        self.audit.record(
            "owner", "login", str(row["display_name"]), {"totp": bool(row["totp_enabled"])}
        )
        return session

    def logout(self, token: str) -> None:
        self.db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (sha256_text(token),))

    def resolve_session(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        row = self.db.query_one(
            "SELECT * FROM auth_sessions WHERE token_hash = ?",
            (sha256_text(token),),
        )
        if row is None:
            return None
        now = utcnow()
        expires = utcnow().__class__.fromisoformat(str(row["expires_at"]))
        seen = utcnow().__class__.fromisoformat(str(row["last_seen"]))
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=now.tzinfo)
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=now.tzinfo)
        if expires < now or (now - seen).total_seconds() > self.settings.idle_lock_minutes * 60:
            self.db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (row["token_hash"],))
            return None
        self.db.execute(
            "UPDATE auth_sessions SET last_seen = ? WHERE token_hash = ?",
            (now.isoformat(), row["token_hash"]),
        )
        return row

    def allowlist(self) -> dict[str, set[str]]:
        row = self._row()
        if row is None:
            return {"telegram": set(), "discord": set(), "slack": set(), "email": set()}

        def one(value: object) -> set[str]:
            text = str(value or "").strip()
            return {text} if text else set()

        return {
            "telegram": one(row["telegram_id"]),
            "discord": one(row["discord_id"]),
            "slack": one(row["slack_id"]),
            "email": one(str(row["email"] or "").lower()),
        }

    def update_channels(
        self,
        *,
        telegram_id: str | None = None,
        discord_id: str | None = None,
        slack_id: str | None = None,
        email: str | None = None,
        confirmed: bool,
    ) -> None:
        if not confirmed:
            raise OwnerError("owner confirmation is required")
        row = self._row()
        if row is None:
            raise OwnerError("no owner")
        mapping = {
            "telegram_id": telegram_id,
            "discord_id": discord_id,
            "slack_id": slack_id,
            "email": None if email is None else email.strip().lower(),
        }
        for column, value in mapping.items():
            if value is None:
                continue
            self.db.execute(f"UPDATE owner SET {column} = ? WHERE id = 1", (value.strip(),))
        self.audit.record(
            "owner",
            "channels_update",
            "",
            {"fields": [k for k, v in mapping.items() if v is not None]},
        )

    def sign(self, payload: bytes) -> str:
        row = self._row()
        if row is None or self.signing_seed is None:
            raise OwnerError("signing key is locked")
        signature = sign_bytes(self.signing_seed, payload)
        if not verify_owner_signature(str(row["signing_public_pem"]), payload, signature):
            raise OwnerError("signature self-check failed")
        return signature

    def public_signing_key(self) -> str:
        row = self._row()
        if row is None:
            raise OwnerError("no owner")
        return str(row["signing_public_pem"])

    def issue_challenge(self, key: str) -> str:
        challenge = os.urandom(32)
        self._challenges[key] = (time.time() + 300, challenge)
        return _b64url_encode(challenge)

    def take_challenge(self, key: str) -> bytes:
        item = self._challenges.pop(key, None)
        if item is None or item[0] < time.time():
            raise OwnerError("passkey challenge expired")
        return item[1]

    def _new_session(self) -> AuthSession:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        now = utcnow()
        expires = now + timedelta(hours=self.settings.session_ttl_hours)
        self.db.execute(
            """
            INSERT INTO auth_sessions (token_hash, csrf_token, created_at, expires_at, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            (sha256_text(token), csrf, now.isoformat(), expires.isoformat(), now.isoformat()),
        )
        return AuthSession(token=token, csrf=csrf, expires_at=expires.isoformat())

    def _row(self) -> dict[str, Any] | None:
        return self.db.query_one("SELECT * FROM owner WHERE id = 1")


# Imported for tests that build raw ECDSA signatures over WebAuthn bytes.
DSS_ENCODE = encode_dss_signature
