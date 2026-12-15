"""Local bot teams. Every clone belongs to the same owner and can only narrow permissions.

Inter-bot calls are accepted only from loopback. Each instance has its own key.
The owner signing key certifies the instance grant. Clones cannot enroll a new owner.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import signal
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from aibot.audit import AuditLog
from aibot.config import Settings
from aibot.crypto import AesGcmCipher
from aibot.db import Database
from aibot.owner import new_signing_keypair, sign_bytes, verify_owner_signature
from aibot.permissions import decide
from aibot.security.bind import LOOPBACK_HOSTS
from aibot.util import canonical, iso_now, sha256_text

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,40}$")
MODE_RANK = {"readonly": 0, "confirm": 1, "autonomous": 2}


class FleetError(Exception):
    pass


class EventRecorder(Protocol):
    def __call__(
        self, event_type: str, severity: str, source_ip: str, detail: dict[str, Any]
    ) -> None:
        """Record a security event."""


@dataclass(frozen=True)
class Profile:
    mode: str
    allow: frozenset[str]
    deny: frozenset[str]
    allow_live_trading: bool
    allow_self_modify: bool
    can_spawn: bool
    max_steps: int
    shell_timeout: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "allow": sorted(self.allow),
            "deny": sorted(self.deny),
            "allow_live_trading": self.allow_live_trading,
            "allow_self_modify": self.allow_self_modify,
            "can_spawn": self.can_spawn,
            "max_steps": self.max_steps,
            "shell_timeout": self.shell_timeout,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Profile:
        mode = str(raw.get("mode", "readonly"))
        if mode not in MODE_RANK:
            raise FleetError("unknown permission mode")
        return cls(
            mode=mode,
            allow=frozenset(str(item) for item in raw.get("allow", [])),
            deny=frozenset(str(item) for item in raw.get("deny", [])),
            allow_live_trading=bool(raw.get("allow_live_trading", False)),
            allow_self_modify=bool(raw.get("allow_self_modify", False)),
            can_spawn=bool(raw.get("can_spawn", False)),
            max_steps=max(1, int(raw.get("max_steps", 4))),
            shell_timeout=max(1, int(raw.get("shell_timeout", 15))),
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> Profile:
        return cls(
            mode=settings.permission_mode if settings.permission_mode in MODE_RANK else "confirm",
            allow=frozenset(settings.allow_tools()),
            deny=frozenset(settings.deny_tools()),
            allow_live_trading=settings.allow_live_trading,
            allow_self_modify=settings.allow_self_modify,
            can_spawn=not settings.clone,
            max_steps=settings.max_steps,
            shell_timeout=settings.shell_timeout,
        )


def narrow_profile(parent: Profile, requested: Profile) -> Profile:
    """Return the child profile, or refuse if it is wider than the parent."""
    if MODE_RANK[requested.mode] > MODE_RANK[parent.mode]:
        raise FleetError(f"clone mode {requested.mode} is wider than parent mode {parent.mode}")
    if requested.allow_live_trading and not parent.allow_live_trading:
        raise FleetError("clone cannot enable live trading")
    if requested.allow_self_modify and not parent.allow_self_modify:
        raise FleetError("clone cannot enable self-modification")
    if requested.can_spawn and not parent.can_spawn:
        raise FleetError("clone cannot gain the ability to spawn")
    if not requested.allow <= parent.allow:
        extra = sorted(requested.allow - parent.allow)
        raise FleetError(
            "clone allow list adds tools the parent does not allow: " + ", ".join(extra)
        )
    if not requested.deny >= parent.deny:
        missing = sorted(parent.deny - requested.deny)
        raise FleetError("clone dropped parent denials: " + ", ".join(missing))
    if requested.max_steps > parent.max_steps:
        raise FleetError("clone max_steps exceeds the parent")
    if requested.shell_timeout > parent.shell_timeout:
        raise FleetError("clone shell timeout exceeds the parent")
    return requested


def assert_local_peer(peer: str) -> None:
    if peer.strip().lower() not in {"127.0.0.1", "::1"}:
        raise FleetError("remote connection refused")


def assert_clone_bind(host: str) -> None:
    if host.strip().lower() not in LOOPBACK_HOSTS:
        raise FleetError("a clone can only listen on 127.0.0.1, localhost, or ::1")


def owner_fingerprint(public_pem: str) -> str:
    return sha256_text(public_pem.strip())


def message_bytes(
    *,
    instance_id: str,
    timestamp: str,
    nonce: str,
    method: str,
    path: str,
    body: bytes,
) -> bytes:
    return (
        f"{instance_id}.{timestamp}.{nonce}.{method.upper()}.{path}.".encode()
        + hashlib.sha256(body).digest()
    )


def sign_fleet_message(seed: bytes, **kwargs: Any) -> str:
    return sign_bytes(seed, message_bytes(**kwargs))


def verify_fleet_message(public_pem: str, signature: str, **kwargs: Any) -> bool:
    return verify_owner_signature(public_pem, message_bytes(**kwargs), signature)


def authorize_request(
    *,
    peer: str,
    instance_id: str,
    timestamp: str,
    nonce: str,
    method: str,
    path: str,
    body: bytes,
    signature: str,
    public_pem: str,
    now: int,
    nonce_seen: bool,
    skew_seconds: int = 60,
) -> None:
    """Refuse remote peers, replays, stale timestamps, and bad signatures."""
    assert_local_peer(peer)
    if not instance_id or not signature or not public_pem:
        raise FleetError("missing fleet credentials")
    try:
        stamp = int(timestamp)
    except ValueError as exc:
        raise FleetError("bad timestamp") from exc
    if abs(now - stamp) > skew_seconds:
        raise FleetError("timestamp outside the allowed window")
    if nonce_seen or len(nonce) < 8:
        raise FleetError("replayed or missing nonce")
    ok = verify_fleet_message(
        public_pem,
        signature,
        instance_id=instance_id,
        timestamp=timestamp,
        nonce=nonce,
        method=method,
        path=path,
        body=body,
    )
    if not ok:
        raise FleetError("fleet signature rejected")


class Fleet:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        audit: AuditLog,
        record_event: EventRecorder,
        cipher: AesGcmCipher,
        signing_seed: Any,
        owner_public_pem: Any,
    ) -> None:
        self.db = db
        self.settings = settings
        self.audit = audit
        self.record_event = record_event
        self.cipher = cipher
        self._signing_seed = signing_seed
        self._owner_public_pem = owner_public_pem
        self._ensure_policy()

    def _ensure_policy(self) -> None:
        row = self.db.query_one("SELECT id FROM fleet_policy WHERE id = 1")
        if row is None:
            self.db.execute(
                "INSERT INTO fleet_policy (id, auto_approve_spawn, max_clones, max_depth) VALUES (1, ?, ?, ?)",
                (
                    1 if self.settings.fleet_auto_approve else 0,
                    self.settings.max_clones,
                    self.settings.max_clone_depth,
                ),
            )

    def policy(self) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM fleet_policy WHERE id = 1")
        assert row is not None
        return {
            "auto_approve_spawn": bool(row["auto_approve_spawn"]),
            "max_clones": int(row["max_clones"]),
            "max_depth": int(row["max_depth"]),
        }

    def set_policy(
        self,
        *,
        auto_approve_spawn: bool,
        max_clones: int,
        max_depth: int,
        confirmed: bool,
    ) -> dict[str, Any]:
        if not confirmed:
            raise FleetError("owner confirmation is required")
        if self.settings.clone:
            raise FleetError("a clone cannot change the fleet policy")
        if max_clones < 0 or max_clones > 32 or max_depth < 0 or max_depth > 4:
            raise FleetError("policy limits are out of range")
        self.db.execute(
            "UPDATE fleet_policy SET auto_approve_spawn = ?, max_clones = ?, max_depth = ? WHERE id = 1",
            (1 if auto_approve_spawn else 0, max_clones, max_depth),
        )
        self._audit("fleet_policy", "owner updated the fleet policy", {"max_clones": max_clones})
        return self.policy()

    def root_profile(self) -> Profile:
        return Profile.from_settings(self.settings)

    def list_instances(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM fleet_instances ORDER BY created_at")
        root = {
            "id": "root",
            "name": "coordinator",
            "role": "Coordinates the local team. This is the owner's bot.",
            "status": "running",
            "model": self.settings.model,
            "base_url": self.settings.base_url,
            "current_task": "",
            "listen_host": "127.0.0.1",
            "listen_port": self.settings.port,
            "profile": self.root_profile().to_dict(),
        }
        return [root, *[self._public(row) for row in rows]]

    def spawn(
        self,
        *,
        name: str,
        role: str,
        mode: str = "readonly",
        model: str = "",
        base_url: str = "",
        deny_extra: list[str] | None = None,
        parent_id: str = "",
        confirmed: bool = False,
        by_model: bool = False,
    ) -> dict[str, Any]:
        if self.settings.clone:
            raise FleetError("a clone cannot start its own fleet")
        policy = self.policy()
        if by_model and not confirmed and not policy["auto_approve_spawn"]:
            raise FleetError("owner approval is required to spawn a clone")
        if not confirmed and not policy["auto_approve_spawn"]:
            raise FleetError("owner approval is required to spawn a clone")
        seed = self._signing_seed()
        if not isinstance(seed, bytes) or len(seed) != 32:
            raise FleetError("the owner signing key is locked")
        public_pem = str(self._owner_public_pem())
        fingerprint = owner_fingerprint(public_pem)
        if not _NAME.match(name):
            raise FleetError("name must be letters, numbers, dash, or underscore")
        if self.db.query_one("SELECT id FROM fleet_instances WHERE name = ?", (name,)):
            raise FleetError("an instance with that name already exists")
        clones = self.db.query("SELECT id, parent_id FROM fleet_instances")
        if len(clones) >= int(policy["max_clones"]):
            raise FleetError("instance cap reached")
        parent = self._parent_profile(parent_id)
        depth = self._depth(parent_id)
        if depth + 1 > int(policy["max_depth"]):
            raise FleetError("clone depth cap reached")
        requested = Profile(
            mode=mode if mode in MODE_RANK else "readonly",
            allow=frozenset(),
            deny=parent.deny | frozenset(deny_extra or []),
            allow_live_trading=False,
            allow_self_modify=False,
            can_spawn=False,
            max_steps=min(parent.max_steps, 4),
            shell_timeout=min(parent.shell_timeout, 15),
        )
        child = narrow_profile(parent, requested)
        instance_id = uuid.uuid4().hex
        root = self.settings.data_path / "fleet" / instance_id
        data_dir = root / "data"
        workspace = root / "workspace"
        data_dir.mkdir(parents=True, exist_ok=True)
        workspace.mkdir(parents=True, exist_ok=True)
        instance_seed, instance_public = new_signing_keypair()
        key_path = root / "instance.key"
        key_path.write_bytes(instance_seed)
        key_path.chmod(0o600)
        grant_body = canonical(
            {
                "instance_id": instance_id,
                "parent_id": parent_id,
                "owner": fingerprint,
                "public_key": instance_public,
                "profile": child.to_dict(),
                "listen_host": "127.0.0.1",
            }
        ).encode()
        grant = sign_bytes(seed, grant_body)
        lock = {
            "owner_public_key": public_pem,
            "owner_fingerprint": fingerprint,
            "grant": grant,
            "grant_body": grant_body.decode(),
        }
        lock_path = root / "owner-lock.json"
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        lock_path.chmod(0o600)
        if not verify_owner_signature(public_pem, grant_body, grant):
            raise FleetError("grant self-check failed")
        if owner_fingerprint(public_pem) != fingerprint:
            raise FleetError("owner fingerprint mismatch")
        now = iso_now()
        self.db.execute(
            """
            INSERT INTO fleet_instances (
                id, name, role, parent_id, status, model, base_url, profile_json,
                data_dir, workspace, public_key_pem, grant_sig, owner_fingerprint,
                current_task, listen_host, listen_port, pid, created_at
            ) VALUES (?, ?, ?, ?, 'stopped', ?, ?, ?, ?, ?, ?, ?, ?, '', '127.0.0.1', 0, 0, ?)
            """,
            (
                instance_id,
                name,
                role[:500],
                parent_id,
                model or self.settings.model,
                base_url or self.settings.base_url,
                child.to_json(),
                str(data_dir),
                str(workspace),
                instance_public,
                grant,
                fingerprint,
                now,
            ),
        )
        self._audit(
            "fleet_spawn",
            f"Spawned clone {name}",
            {"id": instance_id, "mode": child.mode, "owner": fingerprint},
        )
        return self._public(self._row(instance_id))

    def stop(self, instance_id: str) -> dict[str, Any]:
        row = self._row(instance_id)
        pid = int(row["pid"] or 0)
        if pid:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        self.db.execute(
            "UPDATE fleet_instances SET status = 'stopped', pid = 0 WHERE id = ?",
            (instance_id,),
        )
        self._audit("fleet_stop", f"Stopped {row['name']}", {"id": instance_id})
        return self._public(self._row(instance_id))

    def delete(self, instance_id: str, *, confirmed: bool) -> None:
        if not confirmed:
            raise FleetError("owner confirmation is required")
        row = self._row(instance_id)
        self.stop(instance_id)
        folder = Path(str(row["data_dir"])).parent
        if folder.name == instance_id and folder.is_dir():
            shutil.rmtree(folder, ignore_errors=True)
        self.db.execute("DELETE FROM vault_grants WHERE instance_id = ?", (instance_id,))
        self.db.execute("DELETE FROM fleet_messages WHERE instance_id = ?", (instance_id,))
        self.db.execute("DELETE FROM fleet_instances WHERE id = ?", (instance_id,))
        self._audit("fleet_delete", f"Deleted {row['name']}", {"id": instance_id})

    def grant_secret(
        self, instance_id: str, item_id: str, purpose: str, *, confirmed: bool
    ) -> None:
        if not confirmed:
            raise FleetError("owner confirmation is required")
        self._row(instance_id)
        self.db.execute(
            """
            INSERT INTO vault_grants (instance_id, item_id, purpose, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(instance_id, item_id) DO UPDATE SET purpose = excluded.purpose
            """,
            (instance_id, item_id, purpose[:120], iso_now()),
        )
        self._audit(
            "fleet_vault_grant",
            "Owner granted one vault item to a clone",
            {"instance_id": instance_id, "item_id": item_id},
        )

    def vault_use_label(self, instance_id: str, item_id: str, label: str) -> str:
        row = self.db.query_one(
            "SELECT item_id FROM vault_grants WHERE instance_id = ? AND item_id = ?",
            (instance_id, item_id),
        )
        if row is None:
            self._audit(
                "fleet_vault_denied",
                "Clone vault use denied",
                {"instance_id": instance_id, "item_id": item_id},
            )
            raise FleetError("this clone has no grant for that secret")
        self._audit(
            "fleet_vault_use",
            f"Clone used vault item {label}",
            {"instance_id": instance_id, "item_id": item_id},
        )
        return f"Used vault item '{label}' for the clone. The secret was not revealed."

    async def delegate(self, instance_id: str, task: str, llm: Any) -> str:
        row = self._row(instance_id)
        profile = Profile.from_dict(json.loads(str(row["profile_json"])))
        text = task.strip()
        if not text:
            raise FleetError("task is empty")
        self.db.execute(
            "UPDATE fleet_instances SET current_task = ?, status = 'running' WHERE id = ?",
            (text[:180], instance_id),
        )
        self._log(instance_id, "owner", text)
        self._audit("fleet_message", f"Task sent to {row['name']}", {"id": instance_id})
        persona = (
            f"You are {row['name']}, a local clone of the owner's bot. "
            f"Role: {row['role'] or 'assistant'}. "
            "You cannot widen your permissions or enroll a new owner."
        )
        response = await llm.complete(
            [{"role": "system", "content": persona}, {"role": "user", "content": text}],
            [],
            temperature=0.2,
        )
        answer = str(response.content or "")
        for call in getattr(response, "tool_calls", []) or []:
            decision = decide(
                call.name,
                mode=profile.mode,
                allow=set(profile.allow),
                deny=set(profile.deny),
                untrusted=True,
                live_trading=profile.allow_live_trading,
                allow_self_modify=profile.allow_self_modify,
                fleet_auto_approve=False,
            )
            if decision != "allow":
                answer += f"\nDenied {call.name} ({decision}). A clone cannot escalate."
                self._audit(
                    "fleet_denied",
                    f"Clone {row['name']} was refused {call.name}",
                    {"tool": call.name, "decision": decision},
                )
        answer = answer.strip() or "(no reply)"
        self._log(instance_id, "clone", answer)
        self.db.execute(
            "UPDATE fleet_instances SET current_task = '', status = 'stopped' WHERE id = ?",
            (instance_id,),
        )
        return answer

    def messages(self, instance_id: str) -> list[dict[str, str]]:
        self._row(instance_id)
        rows = self.db.query(
            "SELECT direction, body_enc, created_at FROM fleet_messages WHERE instance_id = ? ORDER BY id",
            (instance_id,),
        )
        out = []
        for row in rows:
            try:
                body = self.cipher.decrypt(str(row["body_enc"]))
            except Exception:
                body = ""
            out.append(
                {"direction": str(row["direction"]), "text": body, "ts": str(row["created_at"])}
            )
        return out

    def remember_nonce(self, nonce: str) -> None:
        self.db.execute(
            "INSERT INTO fleet_nonces (nonce, seen_at) VALUES (?, ?)",
            (nonce, iso_now()),
        )

    def nonce_seen(self, nonce: str) -> bool:
        return (
            self.db.query_one("SELECT nonce FROM fleet_nonces WHERE nonce = ?", (nonce,))
            is not None
        )

    def public_key_for(self, instance_id: str) -> str:
        if instance_id in {"root", "owner"}:
            return str(self._owner_public_pem())
        return str(self._row(instance_id)["public_key_pem"])

    def _parent_profile(self, parent_id: str) -> Profile:
        if not parent_id or parent_id == "root":
            return self.root_profile()
        row = self._row(parent_id)
        return Profile.from_dict(json.loads(str(row["profile_json"])))

    def _depth(self, parent_id: str) -> int:
        depth = 0
        current = parent_id
        seen: set[str] = set()
        while current and current != "root":
            if current in seen:
                raise FleetError("parent cycle")
            seen.add(current)
            row = self._row(current)
            depth += 1
            current = str(row["parent_id"])
        return depth

    def _row(self, instance_id: str) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM fleet_instances WHERE id = ?", (instance_id,))
        if row is None:
            raise FleetError("instance not found")
        return row

    def _public(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "role": row["role"],
            "parent_id": row["parent_id"],
            "status": row["status"],
            "model": row["model"],
            "base_url": row["base_url"],
            "current_task": row["current_task"],
            "listen_host": row["listen_host"],
            "listen_port": row["listen_port"],
            "profile": json.loads(str(row["profile_json"])),
            "owner_fingerprint": row["owner_fingerprint"],
        }

    def _log(self, instance_id: str, direction: str, text: str) -> None:
        self.db.execute(
            "INSERT INTO fleet_messages (instance_id, direction, body_enc, created_at) VALUES (?, ?, ?, ?)",
            (instance_id, direction, self.cipher.encrypt(text), iso_now()),
        )

    def _audit(self, action: str, summary: str, detail: dict[str, Any]) -> None:
        self.audit.record("fleet", action, summary, detail)
        self.record_event(
            action,
            "low" if "denied" not in action else "high",
            "127.0.0.1",
            {"summary": summary, **detail},
        )


def constant_time_eq(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)
