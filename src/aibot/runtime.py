"""Wires storage, the owner, the vault, tools, and the agent."""

from __future__ import annotations

import json
import uuid
from typing import Any

from aibot.agent import Agent
from aibot.audit import AuditLog
from aibot.config import Settings, provider_api_key
from aibot.crypto import AesGcmCipher, load_or_create_key
from aibot.db import Database
from aibot.fleet import Fleet
from aibot.inspector.engine import Inspector
from aibot.llm.openai_compat import AnthropicClient, OpenAICompatible
from aibot.memory import MemoryStore
from aibot.owner import OwnerService
from aibot.redaction import Redactor
from aibot.security.anomaly import AnomalyDetector
from aibot.skills import Skill, discover
from aibot.toolbox import ToolContext, ToolSpec, builtin_tools, tool_schemas
from aibot.util import iso_now
from aibot.vault import VaultService


def build_llm(settings: Settings) -> Any:
    key = provider_api_key(settings)
    if settings.provider == "anthropic":
        return AnthropicClient(api_key=key, model=settings.model)
    return OpenAICompatible(base_url=settings.base_url, api_key=key, model=settings.model)


class Runtime:
    def __init__(self, settings: Settings, llm: Any | None = None) -> None:
        self.settings = settings
        self.db = Database(settings.db_file)
        self.redactor = Redactor()
        self.redactor.install_log_filter()
        self.audit_cipher = AesGcmCipher(load_or_create_key(settings.data_path / "audit.key"))
        self.field_cipher = AesGcmCipher()
        self.audit = AuditLog(self.db, self.redactor, self.audit_cipher)
        self.vault = VaultService(settings.data_path / "vault.enc", self.redactor, settings)
        self.owner = OwnerService(self.db, settings, self.field_cipher, self.audit)
        self.anomaly = AnomalyDetector(
            self.db,
            self.audit,
            settings.data_path,
            settings.block_anonymizers,
        )
        if settings.testing:
            self.anomaly.burst_limit = 100000
        self.memory = MemoryStore(self.db, self.field_cipher, self.redactor)
        self.fleet = Fleet(
            self.db,
            settings,
            self.audit,
            self.record_event,
            self.audit_cipher,
            lambda: self.owner.signing_seed,
            self._owner_pem,
        )
        self.inspector = Inspector(
            quarantine_dir=settings.data_path / "quarantine",
            cipher=self.audit_cipher,
            redactor=self.redactor,
            clamscan_bin=settings.clamscan_bin,
        )
        self.skills: list[Skill] = discover(
            [settings.workspace_path / "skills", settings.data_path / "skills"]
        )
        self.llm = llm if llm is not None else build_llm(settings)
        self.background: set[Any] = set()
        self.tool_specs: list[ToolSpec] = builtin_tools()
        self.tool_context = ToolContext(
            settings=settings,
            db=self.db,
            cipher=self.field_cipher,
            redactor=self.redactor,
            vault=self.vault,
            memory=self.memory,
            inspector=self.inspector,
            skills=self.skills,
            background=self.background,
            record_event=self.record_event,
            fleet=self.fleet,
        )
        names = [spec.name for spec in self.tool_specs]
        self._handlers = {spec.name: spec.handler for spec in self.tool_specs}
        self.agent = Agent(
            settings=settings,
            memory=self.memory,
            redactor=self.redactor,
            llm=self.llm,
            tool_runner=self.run_tool,
            tool_names=names,
            tool_schemas=tool_schemas(self.tool_specs),
            skills=self.skills,
            record_event=self.record_event,
            save_approval=self.save_approval,
            load_approval=self.load_approval,
            finish_approval=self.finish_approval,
        )
        self.tool_context.agent = self.agent
        self.failures: dict[str, int] = {}

    def _owner_pem(self) -> str:
        return self.owner.public_signing_key()

    def record_event(
        self, event_type: str, severity: str, source_ip: str, detail: dict[str, Any]
    ) -> None:
        summary = str(detail.get("note") or detail.get("summary") or event_type)
        if "tool" in detail:
            summary = f"{event_type}: {detail['tool']}"
        self.anomaly.record_event(event_type, severity, source_ip, summary, detail)

    async def run_tool(self, name: str, arguments: dict[str, Any], untrusted: bool) -> str:
        del untrusted
        handler = self._handlers.get(name)
        if handler is None:
            return f"Unknown tool {name}."
        try:
            result = await handler(self.tool_context, arguments)
        except Exception as exc:
            result = f"Tool failed: {exc}"
        return self.redactor.scrub(result)

    def save_approval(
        self,
        conversation_id: str,
        tool_name: str,
        call_id: str,
        arguments: dict[str, Any],
        untrusted: bool,
    ) -> str:
        approval_id = uuid.uuid4().hex
        payload = json.dumps({"call_id": call_id, "arguments": arguments})
        self.db.execute(
            """
            INSERT INTO approvals
                (id, conversation_id, tool_name, args_enc, status, reason, untrusted, created_at)
            VALUES (?, ?, ?, ?, 'pending', '', ?, ?)
            """,
            (
                approval_id,
                conversation_id,
                tool_name,
                self.field_cipher.encrypt(payload),
                1 if untrusted else 0,
                iso_now(),
            ),
        )
        return approval_id

    def load_approval(self, approval_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM approvals WHERE id = ?", (approval_id,))
        if row is None:
            return None
        try:
            payload = json.loads(self.field_cipher.decrypt(str(row["args_enc"])))
        except Exception:
            payload = {"arguments": {}}
        return {
            "id": row["id"],
            "conversation_id": row["conversation_id"],
            "tool_name": row["tool_name"],
            "status": row["status"],
            "arguments": payload.get("arguments", {}),
            "untrusted": bool(row["untrusted"]),
            "created_at": row["created_at"],
        }

    def finish_approval(self, approval_id: str, status: str) -> None:
        self.db.execute("UPDATE approvals SET status = ? WHERE id = ?", (status, approval_id))

    def list_approvals(self) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT id, conversation_id, tool_name, status, untrusted, created_at FROM approvals ORDER BY created_at DESC LIMIT 50"
        )
        return rows

    def close(self) -> None:
        self.db.close()
