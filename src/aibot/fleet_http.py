"""Owner routes for the local fleet, plus the loopback inbox."""

from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from aibot.fleet import FleetError, authorize_request
from aibot.runtime import Runtime


class SpawnBody(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    role: str = ""
    mode: str = "readonly"
    model: str = ""
    base_url: str = ""


class PolicyBody(BaseModel):
    auto_approve_spawn: bool = False
    max_clones: int = 4
    max_depth: int = 2


class MessageBody(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


class GrantBody(BaseModel):
    item_id: str
    purpose: str = ""


def _rt(request: Request) -> Runtime:
    runtime: Runtime = request.app.state.runtime
    return runtime


def _confirmed(request: Request) -> bool:
    return request.headers.get("x-owner-confirm", "").lower() == "yes"


def register_fleet_routes(app: FastAPI) -> None:
    @app.get("/api/fleet")
    async def fleet_list(request: Request) -> dict[str, Any]:
        rt = _rt(request)
        return {"instances": rt.fleet.list_instances(), "policy": rt.fleet.policy()}

    @app.post("/api/fleet/spawn")
    async def fleet_spawn(body: SpawnBody, request: Request) -> dict[str, Any]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        try:
            info = _rt(request).fleet.spawn(
                name=body.name,
                role=body.role,
                mode=body.mode,
                model=body.model,
                base_url=body.base_url,
                confirmed=True,
            )
        except FleetError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"instance": info}

    @app.post("/api/fleet/policy")
    async def fleet_policy(body: PolicyBody, request: Request) -> dict[str, Any]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        try:
            policy = _rt(request).fleet.set_policy(
                auto_approve_spawn=body.auto_approve_spawn,
                max_clones=body.max_clones,
                max_depth=body.max_depth,
                confirmed=True,
            )
        except FleetError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"policy": policy}

    @app.post("/api/fleet/{instance_id}/stop")
    async def fleet_stop(instance_id: str, request: Request) -> dict[str, Any]:
        try:
            return {"instance": _rt(request).fleet.stop(instance_id)}
        except FleetError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.delete("/api/fleet/{instance_id}")
    async def fleet_delete(instance_id: str, request: Request) -> dict[str, bool]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        try:
            _rt(request).fleet.delete(instance_id, confirmed=True)
        except FleetError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True}

    @app.get("/api/fleet/{instance_id}/messages")
    async def fleet_messages(instance_id: str, request: Request) -> dict[str, Any]:
        try:
            return {"messages": _rt(request).fleet.messages(instance_id)}
        except FleetError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/fleet/{instance_id}/message")
    async def fleet_message(
        instance_id: str, body: MessageBody, request: Request
    ) -> dict[str, str]:
        rt = _rt(request)
        try:
            reply = await rt.fleet.delegate(instance_id, body.text, rt.llm)
        except FleetError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"reply": reply}

    @app.post("/api/fleet/{instance_id}/grants")
    async def fleet_grant(instance_id: str, body: GrantBody, request: Request) -> dict[str, bool]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        try:
            _rt(request).fleet.grant_secret(instance_id, body.item_id, body.purpose, confirmed=True)
        except FleetError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True}

    @app.post("/api/fleet/inbox")
    async def fleet_inbox(request: Request) -> JSONResponse:
        rt = _rt(request)
        peer = request.client.host if request.client else ""
        raw = await request.body()
        instance_id = request.headers.get("x-aibot-instance", "")
        try:
            from aibot.fleet import assert_local_peer

            assert_local_peer(peer)
            public_pem = rt.fleet.public_key_for(instance_id) if instance_id else ""
            authorize_request(
                peer=peer,
                instance_id=instance_id,
                timestamp=request.headers.get("x-aibot-timestamp", ""),
                nonce=request.headers.get("x-aibot-nonce", ""),
                method=request.method,
                path=request.url.path,
                body=raw,
                signature=request.headers.get("x-aibot-signature", ""),
                public_pem=public_pem,
                now=int(time.time()),
                nonce_seen=rt.fleet.nonce_seen(request.headers.get("x-aibot-nonce", " ")),
            )
        except FleetError as exc:
            rt.record_event(
                "fleet_remote_refused" if "remote" in str(exc) else "fleet_auth_refused",
                "high",
                peer,
                {"summary": str(exc)},
            )
            status = 403 if "remote" in str(exc) else 401
            return JSONResponse({"detail": str(exc)}, status_code=status)
        rt.fleet.remember_nonce(request.headers.get("x-aibot-nonce", ""))
        rt.audit.record("fleet", "fleet_message", instance_id, {"bytes": len(raw)})
        return JSONResponse({"ok": True})
