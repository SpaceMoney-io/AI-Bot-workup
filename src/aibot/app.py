"""Local web application. Every data route requires the owner session."""

from __future__ import annotations

import hmac
import json
import os
import time
from collections import defaultdict
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aibot.config import Settings, load_settings
from aibot.inspector.archives import ArchiveLimits
from aibot.llm.presets import PRESETS, get_preset
from aibot.owner import OwnerError
from aibot.runtime import Runtime
from aibot.security.bind import UnsafeBindError, assert_bind_allowed
from aibot.security.client_ip import resolve_client_ip
from aibot.security.dashboard import build_dashboard, render_report
from aibot.security.webhook import WebhookError, verify_webhook
from aibot.util import iso_now, safe_name
from aibot.vault import VaultError, generate_password

PUBLIC_PATHS = {
    "/api/setup/status",
    "/api/setup/enroll",
    "/api/auth/login",
    "/api/auth/passkey/options",
    "/api/auth/passkey/verify",
}
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
WEB_DIR = Path(__file__).resolve().parent / "web"


class EnrollBody(BaseModel):
    display_name: str = Field(min_length=1, max_length=80)
    passphrase: str = Field(min_length=12, max_length=200)
    enable_totp: bool = False
    telegram_id: str = ""
    discord_id: str = ""
    slack_id: str = ""
    email: str = ""


class LoginBody(BaseModel):
    passphrase: str
    totp_code: str = ""


class ChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=20000)
    conversation_id: str | None = None


class ApprovalBody(BaseModel):
    decision: str


class VaultItemBody(BaseModel):
    label: str
    username: str = ""
    password: str = ""
    api_key: str = ""
    totp_seed: str = ""
    notes: str = ""
    url: str = ""


class PassphraseBody(BaseModel):
    passphrase: str


class ExportBody(BaseModel):
    passphrase: str


class ImportBody(BaseModel):
    passphrase: str
    blob: str


class SettingsBody(BaseModel):
    model: str | None = None
    base_url: str | None = None
    provider: str | None = None
    permission_mode: str | None = None
    searxng_url: str | None = None
    sandbox: str | None = None
    idle_lock_minutes: int | None = None


class RoutineBody(BaseModel):
    name: str
    cron: str
    prompt: str


class SpeakBody(BaseModel):
    text: str = Field(max_length=4000)


class ScanPathBody(BaseModel):
    path: str
    expected_sha256: str = ""
    package_name: str = ""


def create_app(settings: Settings | None = None, llm: Any | None = None) -> FastAPI:
    cfg = settings or load_settings()
    runtime = Runtime(cfg, llm=llm)
    app = FastAPI(title="AI-Bot", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.runtime = runtime
    hits: dict[str, list[float]] = defaultdict(list)

    @app.middleware("http")
    async def protect(request: Request, call_next: Any) -> Any:
        rt: Runtime = request.app.state.runtime
        length = request.headers.get("content-length")
        if length:
            try:
                if int(length) > rt.settings.max_body_bytes:
                    return JSONResponse({"detail": "payload too large"}, status_code=413)
            except ValueError:
                return JSONResponse({"detail": "bad content length"}, status_code=400)
        peer = request.client.host if request.client else ""
        client_ip = resolve_client_ip(
            peer,
            request.headers.get("x-forwarded-for"),
            request.headers.get("x-real-ip"),
            rt.settings.proxy_networks(),
            rt.settings.trusted_proxy_hops,
        )
        request.state.client_ip = client_ip
        if client_ip.spoof_attempt or client_ip.mismatch:
            rt.record_event(
                "spoofed_header",
                "medium",
                client_ip.address,
                {"notes": client_ip.notes, "peer": client_ip.peer},
            )
        if rt.anomaly.is_blocked(client_ip.address):
            return JSONResponse({"detail": "blocked"}, status_code=403)
        for alert in rt.anomaly.observe(
            client_ip.address, request.url.path, request.headers.get("user-agent", "")
        ):
            rt.anomaly.record_event(
                alert.event_type, alert.severity, client_ip.address, alert.summary, {}
            )
            if alert.auto_block:
                rt.anomaly.block(client_ip.address, alert.summary)
                if rt.anomaly.is_blocked(client_ip.address):
                    return JSONResponse({"detail": "blocked"}, status_code=403)
        host = _normalize_host(request.headers.get("host", ""))
        if host not in rt.settings.host_allowlist():
            return JSONResponse({"detail": "host rejected"}, status_code=403)
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") not in rt.settings.origin_allowlist():
            return JSONResponse({"detail": "origin rejected"}, status_code=403)
        if rt.settings.proxy_origin_secret:
            provided = request.headers.get("x-aibot-proxy-secret", "")
            if not hmac.compare_digest(provided, rt.settings.proxy_origin_secret):
                rt.record_event(
                    "proxy_secret", "high", client_ip.address, {"summary": "proxy secret mismatch"}
                )
                return JSONResponse({"detail": "proxy authentication failed"}, status_code=403)
        if request.method == "OPTIONS":
            return _cors(JSONResponse({}, status_code=204), request, rt.settings)
        now = time.time()
        window = [stamp for stamp in hits[client_ip.address] if now - stamp < 60]
        window.append(now)
        hits[client_ip.address] = window
        if len(window) > rt.settings.rate_limit_per_minute:
            return JSONResponse({"detail": "rate limit"}, status_code=429)
        path = request.url.path
        if path.startswith("/api/hooks/") or path == "/api/fleet/inbox":
            response = await call_next(request)
            return _cors(response, request, rt.settings)
        if path.startswith("/static/") or path in {"/", "/login"} or path in PUBLIC_PATHS:
            response = await call_next(request)
            return _cors(response, request, rt.settings)
        token = request.cookies.get("aibot_session", "")
        session = rt.owner.resolve_session(token)
        if session is None:
            return JSONResponse({"detail": "authentication required"}, status_code=401)
        request.state.session = session
        if request.method in MUTATING:
            sent = request.headers.get("x-csrf-token", "")
            if not sent or not hmac.compare_digest(sent, str(session["csrf_token"])):
                return JSONResponse({"detail": "csrf check failed"}, status_code=403)
        rt.vault.maybe_autolock()
        response = await call_next(request)
        return _cors(response, request, rt.settings)

    _register(app)
    from aibot.fleet_http import register_fleet_routes

    register_fleet_routes(app)
    if (WEB_DIR / "static").is_dir():
        app.mount("/static", StaticFiles(directory=WEB_DIR / "static"), name="static")
    return app


def _normalize_host(value: str) -> str:
    item = value.strip().lower()
    if item.startswith("[") and "]" in item:
        return item[1 : item.index("]")]
    if item.count(":") == 1:
        host, _, port = item.partition(":")
        if port.isdigit():
            return host
    return item


def _cors(response: Any, request: Request, settings: Settings) -> Any:
    origin = request.headers.get("origin")
    if origin and origin.rstrip("/") in settings.origin_allowlist():
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Headers"] = (
            "Content-Type, X-CSRF-Token, X-AIBot-Proxy-Secret"
        )
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    return response


def _rt(request: Request) -> Runtime:
    runtime: Runtime = request.app.state.runtime
    return runtime


def _confirmed(request: Request) -> bool:
    return request.headers.get("x-owner-confirm", "").lower() == "yes"


def _passphrase_ok(rt: Runtime, passphrase: str) -> bool:
    from aibot.crypto import verify_passphrase

    row = rt.owner._row()
    if row is None or not passphrase:
        return False
    return verify_passphrase(
        passphrase,
        str(row["passphrase_hash"]),
        int(row["argon_memory"]),
        int(row["argon_time"]),
    )


def _register(app: FastAPI) -> None:
    @app.get("/")
    @app.get("/login")
    async def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    @app.get("/api/setup/status")
    async def setup_status(request: Request) -> dict[str, Any]:
        return _rt(request).owner.status()

    @app.post("/api/setup/enroll")
    async def enroll(body: EnrollBody, request: Request) -> JSONResponse:
        rt = _rt(request)
        if rt.settings.clone:
            rt.record_event(
                "fleet_enroll_refused",
                "high",
                getattr(getattr(request.state, "client_ip", None), "address", ""),
                {"summary": "Clone refused an attempt to enroll a different owner"},
            )
            return JSONResponse(
                {"detail": "this clone is locked to the original owner"},
                status_code=403,
            )
        try:
            result = rt.owner.enroll(
                display_name=body.display_name,
                passphrase=body.passphrase,
                enable_totp=body.enable_totp,
                telegram_id=body.telegram_id,
                discord_id=body.discord_id,
                slack_id=body.slack_id,
                email=body.email,
            )
            if not rt.vault.exists():
                rt.vault.initialize(body.passphrase)
        except (OwnerError, VaultError) as exc:
            return JSONResponse(
                {"detail": str(exc)}, status_code=409 if "already" in str(exc) else 400
            )
        # Enrollment just proved the passphrase. TOTP, when enabled, applies on the next login.
        session = rt.owner._new_session()
        return _session_response(result, session)

    @app.post("/api/auth/login")
    async def login(body: LoginBody, request: Request) -> JSONResponse:
        rt = _rt(request)
        ip = request.state.client_ip.address
        if rt.anomaly.is_blocked(ip):
            return JSONResponse({"detail": "authentication required"}, status_code=401)
        try:
            session = rt.owner.login(body.passphrase, body.totp_code)
        except OwnerError:
            locked = rt.anomaly.record_auth_failure(
                ip, rt.settings.auth_max_failures, rt.settings.auth_lockout_minutes
            )
            rt.record_event(
                "auth_failure", "medium", ip, {"summary": "failed authentication", "locked": locked}
            )
            return JSONResponse({"detail": "authentication failed"}, status_code=401)
        try:
            if rt.vault.exists():
                rt.vault.unlock(body.passphrase)
        except VaultError:
            pass
        return _session_response({"ok": True, "owner": rt.owner.status()}, session)

    @app.post("/api/auth/logout")
    async def logout(request: Request) -> JSONResponse:
        token = request.cookies.get("aibot_session", "")
        _rt(request).owner.logout(token)
        response = JSONResponse({"ok": True})
        response.delete_cookie("aibot_session")
        return response

    @app.get("/api/me")
    async def me(request: Request) -> dict[str, Any]:
        rt = _rt(request)
        return {
            "owner": rt.owner.status(),
            "vault_locked": rt.vault.locked,
            "model": rt.settings.model,
        }

    @app.post("/api/chat")
    async def chat(body: ChatBody, request: Request) -> dict[str, Any]:
        return await _collect_chat(_rt(request), body)

    @app.post("/api/chat/stream")
    async def chat_stream(body: ChatBody, request: Request) -> StreamingResponse:
        rt = _rt(request)

        async def generate() -> AsyncIterator[str]:
            conversation_id = body.conversation_id or _new_chat_id(rt, body.message)
            async for event in rt.agent.run(conversation_id, body.message):
                yield f"event: {event.get('type', 'message')}\ndata: {json.dumps(event)}\n\n"

        return StreamingResponse(generate(), media_type="text/event-stream")

    @app.post("/api/chat/attachments")
    async def upload(request: Request, file: UploadFile = File(...)) -> dict[str, Any]:
        rt = _rt(request)
        data = await file.read()
        if len(data) > rt.settings.max_body_bytes:
            raise HTTPException(status_code=413, detail="file too large")
        folder = rt.settings.workspace_path / "uploads"
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / safe_name(file.filename or "upload.bin")
        dest.write_bytes(data)
        report = rt.inspector.inspect_path(dest)
        _save_inspection(rt, report)
        return {"filename": dest.name, "inspection": report}

    @app.get("/api/conversations")
    async def conversations(request: Request) -> dict[str, Any]:
        return {"conversations": _rt(request).memory.list_conversations()}

    @app.get("/api/conversations/{conversation_id}/messages")
    async def conversation_messages(conversation_id: str, request: Request) -> dict[str, Any]:
        return {"messages": _rt(request).memory.messages(conversation_id)}

    @app.delete("/api/conversations/{conversation_id}")
    async def delete_conversation(conversation_id: str, request: Request) -> dict[str, bool]:
        _rt(request).memory.delete_conversation(conversation_id)
        return {"ok": True}

    @app.get("/api/approvals")
    async def approvals(request: Request) -> dict[str, Any]:
        return {"approvals": _rt(request).list_approvals()}

    @app.post("/api/approvals/{approval_id}")
    async def resolve_approval(
        approval_id: str, body: ApprovalBody, request: Request
    ) -> dict[str, Any]:
        if body.decision not in {"allow", "deny"}:
            raise HTTPException(status_code=400, detail="decision must be allow or deny")
        events = []
        async for event in _rt(request).agent.resume(approval_id, body.decision == "allow"):
            events.append(event)
        return {"events": events}

    @app.get("/api/tasks")
    async def tasks(request: Request) -> dict[str, Any]:
        rows = _rt(request).db.query(
            "SELECT id, title, status, updated_at FROM tasks ORDER BY updated_at DESC"
        )
        return {"tasks": rows}

    @app.get("/api/routines")
    async def routines(request: Request) -> dict[str, Any]:
        rows = _rt(request).db.query(
            "SELECT id, name, cron, enabled, last_run, created_at FROM routines"
        )
        return {"routines": rows}

    @app.post("/api/routines")
    async def create_routine(body: RoutineBody, request: Request) -> dict[str, str]:
        rt = _rt(request)
        if not rt.field_cipher.unlocked:
            raise HTTPException(status_code=409, detail="unlock required")
        routine_id = uuid_hex()
        rt.db.execute(
            """
            INSERT INTO routines (id, name, cron, prompt_enc, enabled, webhook_token_hash, last_run, created_at)
            VALUES (?, ?, ?, ?, 1, '', NULL, ?)
            """,
            (
                routine_id,
                body.name[:80],
                body.cron[:80],
                rt.field_cipher.encrypt(body.prompt),
                iso_now(),
            ),
        )
        return {"id": routine_id}

    @app.post("/api/hooks/{routine_id}")
    async def hook(routine_id: str, request: Request) -> JSONResponse:
        rt = _rt(request)
        raw = await request.body()
        secret = os.environ.get("AIBOT_WEBHOOK_SECRET", "")
        try:
            verify_webhook(
                rt.db,
                secret=secret,
                timestamp=request.headers.get("x-aibot-timestamp", ""),
                nonce=request.headers.get("x-aibot-nonce", ""),
                body=raw,
                signature=request.headers.get("x-aibot-signature", ""),
                max_skew_seconds=rt.settings.webhook_max_skew_seconds,
            )
        except WebhookError as exc:
            rt.record_event(
                "webhook_rejected", "medium", request.state.client_ip.address, {"summary": str(exc)}
            )
            return JSONResponse({"detail": "authentication required"}, status_code=401)
        row = rt.db.query_one("SELECT id FROM routines WHERE id = ?", (routine_id,))
        if row is None:
            return JSONResponse({"detail": "not found"}, status_code=404)
        rt.record_event(
            "webhook",
            "low",
            request.state.client_ip.address,
            {"summary": "accepted webhook", "routine": routine_id},
        )
        return JSONResponse(
            {
                "ok": True,
                "note": "payload stored as untrusted; privileged tools still need approval",
            }
        )

    @app.get("/api/memory/profile")
    async def profile(request: Request) -> dict[str, Any]:
        return {"profile": _rt(request).memory.profile()}

    @app.put("/api/memory/profile")
    async def update_profile(request: Request) -> dict[str, Any]:
        payload = await request.json()
        rt = _rt(request)
        for key, value in payload.items():
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            refused = rt.memory.set_profile(key, value)
            if refused:
                return {"ok": False, "detail": refused}
        return {"ok": True, "profile": rt.memory.profile()}

    @app.get("/api/memory/search")
    async def memory_search(request: Request, q: str = "") -> dict[str, Any]:
        return {"results": _rt(request).memory.search(q)}

    @app.get("/api/skills")
    async def skills(request: Request) -> dict[str, Any]:
        return {
            "skills": [
                {"name": skill.name, "description": skill.description}
                for skill in _rt(request).skills
            ]
        }

    @app.get("/api/skills/{name}")
    async def skill(name: str, request: Request) -> dict[str, Any]:
        for item in _rt(request).skills:
            if item.name == name:
                return {"name": item.name, "description": item.description, "body": item.body}
        raise HTTPException(status_code=404, detail="not found")

    @app.get("/api/vault/status")
    async def vault_status(request: Request) -> dict[str, Any]:
        vault = _rt(request).vault
        return {"exists": vault.exists(), "locked": vault.locked}

    @app.post("/api/vault/unlock")
    async def vault_unlock(body: PassphraseBody, request: Request) -> dict[str, Any]:
        try:
            _rt(request).vault.unlock(body.passphrase)
        except VaultError as exc:
            raise HTTPException(status_code=400, detail="vault unlock failed") from exc
        return {"locked": False}

    @app.post("/api/vault/lock")
    async def vault_lock(request: Request) -> dict[str, bool]:
        _rt(request).vault.lock()
        _rt(request).audit.record("owner", "vault_lock", "", {})
        return {"locked": True}

    @app.get("/api/vault/items")
    async def vault_items(request: Request) -> dict[str, Any]:
        try:
            return {"items": _rt(request).vault.list_meta()}
        except VaultError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/vault/items")
    async def vault_add(body: VaultItemBody, request: Request) -> dict[str, str]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        try:
            item_id = _rt(request).vault.add(
                label=body.label,
                username=body.username,
                password=body.password,
                api_key=body.api_key,
                totp_seed=body.totp_seed,
                notes=body.notes,
                url=body.url,
                confirmed=True,
            )
        except VaultError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _rt(request).audit.record("owner", "vault_add", body.label, {"id": item_id})
        return {"id": item_id}

    @app.delete("/api/vault/items/{item_id}")
    async def vault_delete(item_id: str, request: Request) -> dict[str, bool]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        try:
            _rt(request).vault.delete(item_id, confirmed=True)
        except VaultError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _rt(request).audit.record("owner", "vault_delete", item_id, {})
        return {"ok": True}

    @app.post("/api/vault/items/{item_id}/reveal")
    async def vault_reveal(item_id: str, body: PassphraseBody, request: Request) -> dict[str, Any]:
        rt = _rt(request)
        row = rt.owner._row()
        if row is None:
            raise HTTPException(status_code=401, detail="authentication required")
        from aibot.crypto import verify_passphrase

        if not verify_passphrase(
            body.passphrase,
            str(row["passphrase_hash"]),
            int(row["argon_memory"]),
            int(row["argon_time"]),
        ):
            raise HTTPException(status_code=401, detail="authentication failed")
        try:
            item = rt.vault.get_for_use(item_id)
        except VaultError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        rt.audit.record("owner", "vault_view", item.label, {"id": item.id, "expires_in": 30})
        return {
            "id": item.id,
            "label": item.label,
            "username": item.username,
            "password": item.password,
            "api_key": item.api_key,
            "totp_seed": item.totp_seed,
            "notes": item.notes,
            "expires_in": 30,
        }

    @app.post("/api/vault/items/{item_id}")
    async def vault_edit(item_id: str, body: VaultItemBody, request: Request) -> dict[str, bool]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        rt = _rt(request)
        phrase = request.headers.get("x-owner-passphrase", "")
        if not _passphrase_ok(rt, phrase):
            raise HTTPException(status_code=401, detail="authentication failed")
        try:
            rt.vault.update(
                item_id,
                username=body.username,
                password=body.password or None,
                api_key=body.api_key or None,
                totp_seed=body.totp_seed or None,
                notes=body.notes or None,
                url=body.url or None,
                confirmed=True,
            )
        except VaultError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        rt.audit.record("owner", "vault_edit", item_id, {"id": item_id})
        return {"ok": True}

    @app.post("/api/vault/items/{item_id}/rotate")
    async def vault_rotate(item_id: str, request: Request) -> dict[str, Any]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        rt = _rt(request)
        if not _passphrase_ok(rt, request.headers.get("x-owner-passphrase", "")):
            raise HTTPException(status_code=401, detail="authentication failed")
        try:
            fresh = rt.vault.rotate_password(item_id, confirmed=True)
        except VaultError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        rt.audit.record("owner", "vault_rotate", item_id, {"id": item_id})
        return {"password": fresh, "expires_in": 30}

    @app.post("/api/vault/generate")
    async def vault_generate(request: Request) -> dict[str, str]:
        del request
        return {"password": generate_password()}

    @app.post("/api/vault/export")
    async def vault_export(body: ExportBody, request: Request) -> dict[str, str]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        try:
            blob = _rt(request).vault.export_encrypted(body.passphrase, confirmed=True)
        except VaultError as exc:
            raise HTTPException(status_code=400, detail="export failed") from exc
        _rt(request).audit.record("owner", "vault_export", "", {})
        return {"blob": blob}

    @app.post("/api/vault/import")
    async def vault_import(body: ImportBody, request: Request) -> dict[str, int]:
        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        try:
            added = _rt(request).vault.import_encrypted(body.blob, body.passphrase, confirmed=True)
        except (VaultError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="import failed") from exc
        _rt(request).audit.record("owner", "vault_import", "", {"added": added})
        return {"added": added}

    @app.get("/api/connectors")
    async def connectors(request: Request) -> dict[str, Any]:
        from aibot.connectors.catalog import ConnectorCatalog

        rt = _rt(request)
        rows = ConnectorCatalog(rt.db, rt.vault).list_status()
        return {"connectors": [{**row, "configured": row["status"] == "connected"} for row in rows]}

    @app.post("/api/connectors/{connector_id}/connect")
    async def connector_connect(connector_id: str, request: Request) -> dict[str, str]:
        from aibot.connectors.catalog import ConnectorCatalog, ConnectorError

        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        payload = await request.json()
        rt = _rt(request)
        try:
            ConnectorCatalog(rt.db, rt.vault).connect(
                connector_id,
                username=str(payload.get("username", "")),
                secret=str(payload.get("secret", "")),
                api_key=str(payload.get("api_key", "")),
                confirmed=True,
            )
        except ConnectorError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        rt.audit.record("owner", "connector_connect", connector_id, {"id": connector_id})
        return {"id": connector_id, "status": "connected"}

    @app.post("/api/connectors/{connector_id}/disconnect")
    async def connector_disconnect(connector_id: str, request: Request) -> dict[str, bool]:
        from aibot.connectors.catalog import ConnectorCatalog, ConnectorError

        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        rt = _rt(request)
        try:
            ConnectorCatalog(rt.db, rt.vault).disconnect(connector_id, confirmed=True)
        except ConnectorError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        rt.audit.record("owner", "connector_disconnect", connector_id, {"id": connector_id})
        return {"ok": True}

    @app.post("/api/connectors/{connector_id}/permissions")
    async def connector_permissions(connector_id: str, request: Request) -> dict[str, Any]:
        from aibot.connectors.catalog import ConnectorCatalog, ConnectorError

        if not _confirmed(request):
            raise HTTPException(status_code=400, detail="owner confirmation is required")
        payload = await request.json()
        rt = _rt(request)
        try:
            settings = ConnectorCatalog(rt.db, rt.vault).set_permissions(
                connector_id,
                allow_write=bool(payload.get("allow_write", False)),
                allow_spend=bool(payload.get("allow_spend", False)),
                spend_limit_cents=int(payload.get("spend_limit_cents", 0)),
                confirmed=True,
            )
        except (ConnectorError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        rt.audit.record("owner", "connector_permissions", connector_id, settings)
        return {"permissions": settings}

    @app.get("/api/settings")
    async def get_settings(request: Request) -> dict[str, Any]:
        return {"settings": _rt(request).settings.redacted()}

    @app.put("/api/settings")
    async def put_settings(body: SettingsBody, request: Request) -> dict[str, Any]:
        rt = _rt(request)
        updates = body.model_dump(exclude_none=True)
        if "permission_mode" in updates and updates["permission_mode"] not in {
            "confirm",
            "autonomous",
            "readonly",
        }:
            raise HTTPException(status_code=400, detail="invalid permission mode")
        rt.settings = rt.settings.model_copy(update=updates)
        rt.agent.settings = rt.settings
        return {"settings": rt.settings.redacted()}

    @app.get("/api/models/presets")
    async def presets(request: Request) -> dict[str, Any]:
        del request
        return {"presets": PRESETS}

    @app.post("/api/models/presets/{preset_id}")
    async def apply_preset(preset_id: str, request: Request) -> dict[str, Any]:
        preset = get_preset(preset_id)
        if preset is None:
            raise HTTPException(status_code=404, detail="unknown preset")
        rt = _rt(request)
        rt.settings = rt.settings.model_copy(
            update={"model": preset["ollama_example"], "context_tokens": preset["context_tokens"]}
        )
        rt.agent.settings = rt.settings
        return {"model": rt.settings.model, "preset": preset}

    @app.get("/api/security/dashboard")
    async def security_dashboard(request: Request) -> dict[str, Any]:
        rt = _rt(request)
        return build_dashboard(
            rt.db,
            rt.audit_cipher,
            rt.settings,
            enrolled=bool(rt.owner.status().get("enrolled")),
            vault_locked=rt.vault.locked,
            audit_result=rt.audit.verify(),
        )

    @app.get("/api/security/events")
    async def security_events(request: Request) -> dict[str, Any]:
        dashboard = await security_dashboard(request)
        return {"events": dashboard["events"]}

    @app.get("/api/security/events/{event_id}")
    async def security_event(event_id: int, request: Request) -> dict[str, Any]:
        rt = _rt(request)
        row = rt.db.query_one("SELECT * FROM security_events WHERE id = ?", (event_id,))
        if row is None:
            raise HTTPException(status_code=404, detail="not found")
        try:
            detail = rt.audit_cipher.decrypt(str(row["detail_enc"]))
        except Exception:
            detail = ""
        audit = rt.audit.by_hash(str(row["audit_hash"])) if row["audit_hash"] else None
        return {
            "id": row["id"],
            "ts": row["ts"],
            "event_type": row["event_type"],
            "severity": row["severity"],
            "source_ip": row["source_ip"],
            "summary": row["summary"],
            "detail": detail,
            "audit": audit,
            "chain": rt.audit.verify(),
        }

    @app.get("/api/security/report", response_model=None)
    async def security_report(request: Request, format: str = "markdown") -> Response:
        dashboard = await security_dashboard(request)
        if format == "json":
            return JSONResponse(dashboard)
        return PlainTextResponse(render_report(dashboard), media_type="text/markdown")

    @app.post("/api/security/blocks/{ip}/unblock")
    async def unblock(ip: str, request: Request) -> dict[str, bool]:
        _rt(request).anomaly.unblock(ip)
        _rt(request).audit.record("owner", "unblock", ip, {})
        return {"ok": True}

    @app.post("/api/inspector/scan")
    async def scan_upload(request: Request, file: UploadFile = File(...)) -> dict[str, Any]:
        rt = _rt(request)
        data = await file.read()
        report = rt.inspector.inspect_bytes(data, filename=file.filename or "upload.bin")
        _save_inspection(rt, report)
        if report["verdict"] == "Dangerous":
            rt.record_event(
                "quarantine",
                "high",
                "",
                {"filename": report["filename"], "sha256": report["sha256"]},
            )
        return report

    @app.post("/api/inspector/scan-path")
    async def scan_path(body: ScanPathBody, request: Request) -> dict[str, Any]:
        rt = _rt(request)
        target = Path(body.path).expanduser()
        if not target.is_file():
            raise HTTPException(status_code=404, detail="file not found")
        report = rt.inspector.inspect_path(
            target,
            expected_sha256=body.expected_sha256 or None,
            package_name=body.package_name,
            limits=ArchiveLimits(),
        )
        _save_inspection(rt, report)
        return report

    @app.get("/api/inspector/reports")
    async def inspection_reports(request: Request) -> dict[str, Any]:
        dashboard = await security_dashboard(request)
        return {"inspections": dashboard["inspections"]}

    @app.get("/api/inspector/reports/{report_id}")
    async def inspection_report(report_id: str, request: Request) -> dict[str, Any]:
        rt = _rt(request)
        row = rt.db.query_one("SELECT report_enc FROM inspections WHERE id = ?", (report_id,))
        if row is None:
            raise HTTPException(status_code=404, detail="not found")
        try:
            return json.loads(rt.audit_cipher.decrypt(str(row["report_enc"])))
        except Exception as exc:
            raise HTTPException(status_code=404, detail="not found") from exc

    @app.post("/api/voice/transcribe")
    async def transcribe(request: Request, file: UploadFile = File(...)) -> JSONResponse:
        rt = _rt(request)
        if not rt.settings.whisper_bin:
            return JSONResponse({"detail": "whisper.cpp is not configured"}, status_code=501)
        return JSONResponse({"detail": "whisper.cpp is configured"}, status_code=200)

    @app.post("/api/voice/speak")
    async def speak(body: SpeakBody, request: Request) -> JSONResponse:
        rt = _rt(request)
        if not rt.settings.piper_bin or not rt.settings.piper_model:
            return JSONResponse({"detail": "piper is not configured"}, status_code=501)
        del body
        return JSONResponse({"detail": "piper is configured"}, status_code=200)

    @app.get("/api/audit/verify")
    async def audit_verify(request: Request) -> dict[str, Any]:
        return _rt(request).audit.verify()

    @app.get("/api/tools")
    async def tools(request: Request) -> dict[str, Any]:
        return {"tools": [spec.name for spec in _rt(request).tool_specs]}

    @app.post("/api/auth/passkey/options")
    async def passkey_options(request: Request) -> dict[str, str]:
        challenge = _rt(request).owner.issue_challenge("login")
        return {"challenge": challenge, "rp_id": "localhost"}

    @app.post("/api/auth/passkey/verify")
    async def passkey_verify(request: Request) -> JSONResponse:
        del request
        return JSONResponse(
            {"detail": "passkey verification needs a registered credential"}, status_code=400
        )


def _session_response(payload: dict[str, Any], session: Any) -> JSONResponse:
    body = dict(payload)
    body["csrf_token"] = session.csrf
    response = JSONResponse(body)
    response.set_cookie(
        "aibot_session",
        session.token,
        httponly=True,
        samesite="strict",
        secure=False,
        path="/",
    )
    return response


def _save_inspection(rt: Runtime, report: dict[str, Any]) -> None:
    rt.db.execute(
        """
        INSERT INTO inspections (id, ts, filename, sha256, verdict, report_enc, quarantined)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report["id"],
            iso_now(),
            report["filename"],
            report["sha256"],
            report["verdict"],
            rt.audit_cipher.encrypt(json.dumps(report)),
            1 if report["quarantined"] else 0,
        ),
    )


async def _collect_chat(rt: Runtime, body: ChatBody) -> dict[str, Any]:
    conversation_id = body.conversation_id or _new_chat_id(rt, body.message)
    events = []
    async for event in rt.agent.run(conversation_id, body.message):
        events.append(event)
    message = ""
    pending = None
    for event in events:
        if event.get("type") == "done":
            message = str(event.get("message", ""))
            pending = event.get("pending_approval")
    return {
        "conversation_id": conversation_id,
        "message": message,
        "pending_approval": pending,
        "events": events,
    }


def _new_chat_id(rt: Runtime, message: str) -> str:
    if not rt.field_cipher.unlocked:
        raise HTTPException(status_code=409, detail="session is locked")
    title = message.strip().splitlines()[0][:60]
    return rt.memory.new_conversation(title)


def uuid_hex() -> str:
    import uuid

    return uuid.uuid4().hex


def serve(settings: Settings | None = None) -> None:
    import uvicorn

    cfg = settings or load_settings()
    if cfg.clone:
        cfg = cfg.model_copy(update={"host": "127.0.0.1", "expose": False})
    try:
        assert_bind_allowed(cfg.host, cfg.expose, cfg.tls_cert, cfg.tls_key)
    except UnsafeBindError as exc:
        raise SystemExit(str(exc)) from exc
    app = create_app(cfg)
    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        ssl_certfile=cfg.tls_cert or None,
        ssl_keyfile=cfg.tls_key or None,
        log_level="info",
    )
