from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from aibot.app import create_app
from aibot.config import Settings
from aibot.fleet import (
    FleetError,
    Profile,
    assert_clone_bind,
    assert_local_peer,
    authorize_request,
    narrow_profile,
    owner_fingerprint,
    sign_fleet_message,
)
from aibot.owner import new_signing_keypair
from aibot.permissions import decide
from aibot.runtime import Runtime
from tests.conftest import PASSPHRASE, auth_headers, enroll


def _runtime(settings: Settings) -> Runtime:
    runtime = Runtime(settings)
    runtime.owner.enroll(display_name="Ada", passphrase=PASSPHRASE)
    runtime.vault.initialize(PASSPHRASE)
    return runtime


def test_clone_cannot_widen_permissions() -> None:
    parent = Profile.from_dict(
        {
            "mode": "confirm",
            "allow": [],
            "deny": ["shell"],
            "allow_live_trading": False,
            "allow_self_modify": False,
            "can_spawn": True,
            "max_steps": 4,
            "shell_timeout": 15,
        }
    )
    with pytest.raises(FleetError):
        narrow_profile(parent, Profile.from_dict({**parent.to_dict(), "mode": "autonomous"}))
    with pytest.raises(FleetError):
        narrow_profile(
            parent, Profile.from_dict({**parent.to_dict(), "deny": [], "can_spawn": False})
        )
    with pytest.raises(FleetError):
        narrow_profile(parent, Profile.from_dict({**parent.to_dict(), "allow_live_trading": True}))
    child = narrow_profile(
        parent, Profile.from_dict({**parent.to_dict(), "mode": "readonly", "can_spawn": False})
    )
    assert (
        decide(
            "shell",
            mode=child.mode,
            allow=set(child.allow),
            deny=set(child.deny),
            untrusted=False,
            live_trading=child.allow_live_trading,
            allow_self_modify=child.allow_self_modify,
        )
        == "deny"
    )


def test_remote_peer_and_bad_signature_are_refused() -> None:
    with pytest.raises(FleetError):
        assert_local_peer("203.0.113.8")
    with pytest.raises(FleetError):
        assert_clone_bind("0.0.0.0")
    seed, public = new_signing_keypair()
    body = b"{}"
    kwargs = {
        "instance_id": "abc",
        "timestamp": str(int(time.time())),
        "nonce": "nonce-12345678",
        "method": "POST",
        "path": "/api/fleet/inbox",
        "body": body,
    }
    good = sign_fleet_message(seed, **kwargs)
    authorize_request(
        peer="127.0.0.1",
        signature=good,
        public_pem=public,
        now=int(kwargs["timestamp"]),
        nonce_seen=False,
        **kwargs,
    )
    with pytest.raises(FleetError):
        authorize_request(
            peer="203.0.113.8",
            signature=good,
            public_pem=public,
            now=int(kwargs["timestamp"]),
            nonce_seen=False,
            **kwargs,
        )
    with pytest.raises(FleetError):
        authorize_request(
            peer="127.0.0.1",
            signature="not-a-signature",
            public_pem=public,
            now=int(kwargs["timestamp"]),
            nonce_seen=False,
            **kwargs,
        )


def test_spawn_locks_the_same_owner_and_caps(settings: Settings) -> None:
    runtime = _runtime(settings)
    first = runtime.fleet.spawn(
        name="researcher", role="find sources", mode="readonly", confirmed=True
    )
    lock = json.loads(
        (settings.data_path / "fleet" / first["id"] / "owner-lock.json").read_text(encoding="utf-8")
    )
    assert lock["owner_fingerprint"] == owner_fingerprint(runtime.owner.public_signing_key())
    assert lock["owner_public_key"] == runtime.owner.public_signing_key()
    with pytest.raises(FleetError, match="wider"):
        runtime.fleet.spawn(name="wide", role="nope", mode="autonomous", confirmed=True)
    runtime.fleet.set_policy(auto_approve_spawn=False, max_clones=1, max_depth=2, confirmed=True)
    with pytest.raises(FleetError, match="cap"):
        runtime.fleet.spawn(name="second", role="nope", mode="readonly", confirmed=True)
    clone_settings = settings.model_copy(update={"clone": True})
    clone = Runtime(clone_settings)
    with pytest.raises(FleetError):
        clone.fleet.spawn(name="nested", role="nope", confirmed=True)
    clone.close()
    runtime.close()


def test_clone_enroll_and_remote_inbox_refused(settings: Settings) -> None:
    clone_settings = settings.model_copy(
        update={"clone": True, "host": "127.0.0.1", "expose": False}
    )
    app = create_app(clone_settings)
    with TestClient(app, client=("203.0.113.8", 9)) as remote:
        refused = remote.post("/api/fleet/inbox", content=b"{}")
        assert refused.status_code == 403
        enroll_remote = remote.post(
            "/api/setup/enroll",
            json={"display_name": "Eve", "passphrase": PASSPHRASE},
        )
        assert enroll_remote.status_code == 403
    with TestClient(app, client=("127.0.0.1", 9)) as local:
        missing = local.post("/api/fleet/inbox", content=b"{}")
        assert missing.status_code == 401
        blocked = local.post(
            "/api/setup/enroll",
            json={"display_name": "Eve", "passphrase": PASSPHRASE},
        )
        assert blocked.status_code == 403


def test_owner_can_spawn_from_the_api(client: TestClient) -> None:
    token = enroll(client)
    headers = {**auth_headers(token), "X-Owner-Confirm": "yes"}
    created = client.post(
        "/api/fleet/spawn",
        headers=headers,
        json={"name": "helper", "role": "draft notes", "mode": "readonly"},
    )
    assert created.status_code == 200, created.text
    listed = client.get("/api/fleet")
    assert listed.status_code == 200
    names = [item["name"] for item in listed.json()["instances"]]
    assert "helper" in names and "coordinator" in names
    denied = client.post(
        "/api/fleet/spawn",
        headers=headers,
        json={"name": "boss", "role": "too much", "mode": "autonomous"},
    )
    assert denied.status_code == 400


def test_vault_grant_does_not_reveal_secret(settings: Settings) -> None:
    runtime = _runtime(settings)
    secret = "VaultGrantSecret99"
    item_id = runtime.vault.add(label="bank", password=secret, confirmed=True)
    info = runtime.fleet.spawn(name="reader", role="read only", mode="readonly", confirmed=True)
    with pytest.raises(FleetError):
        runtime.fleet.vault_use_label(info["id"], item_id, "bank")
    runtime.fleet.grant_secret(info["id"], item_id, "fill", confirmed=True)
    receipt = runtime.fleet.vault_use_label(info["id"], item_id, "bank")
    assert secret not in receipt
    assert runtime.audit.contains_plaintext(secret) is False
    runtime.close()


def test_delegate_records_audit(settings: Settings) -> None:
    import asyncio

    from aibot.llm.types import LLMResponse

    class Scripted:
        async def complete(
            self,
            messages: list[object],
            tools: list[object] | None = None,
            temperature: float = 0.2,
        ) -> LLMResponse:
            del messages, tools, temperature
            return LLMResponse(content="sources found")

    runtime = _runtime(settings)
    info = runtime.fleet.spawn(name="scout", role="search", mode="readonly", confirmed=True)
    reply = asyncio.run(runtime.fleet.delegate(info["id"], "find the paper", Scripted()))
    assert reply == "sources found"
    texts = [item["text"] for item in runtime.fleet.messages(info["id"])]
    assert "find the paper" in texts
    assert runtime.audit.verify()["ok"] is True
    runtime.close()
