"""Agent loop. Permissions and redaction wrap every tool call."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from aibot.config import Settings
from aibot.llm.context import fit_messages
from aibot.llm.parser import parse_tool_calls
from aibot.llm.types import LLMResponse, ToolCallingUnsupported
from aibot.memory import MemoryStore
from aibot.permissions import decide
from aibot.prompts import system_prompt
from aibot.redaction import Redactor
from aibot.security.injection import fence_untrusted, looks_like_injection
from aibot.skills import Skill
from aibot.util import iso_now

ToolRunner = Callable[[str, dict[str, Any], bool], Awaitable[str]]
EventRecorder = Callable[[str, str, str, dict[str, Any]], None]


def _chunks(text: str, size: int = 24) -> list[str]:
    if not text:
        return []
    return [text[index : index + size] for index in range(0, len(text), size)]


def _encode_assistant(response: LLMResponse) -> str:
    return json.dumps(
        {
            "content": response.content,
            "tool_calls": [
                {"id": call.id, "name": call.name, "arguments": call.arguments}
                for call in response.tool_calls
            ],
        }
    )


def _to_api(message: dict[str, Any]) -> dict[str, Any]:
    if message["role"] == "assistant":
        try:
            payload = json.loads(message["content"])
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict) and "tool_calls" in payload:
            calls = []
            for call in payload["tool_calls"]:
                calls.append(
                    {
                        "id": call["id"],
                        "type": "function",
                        "function": {
                            "name": call["name"],
                            "arguments": json.dumps(call["arguments"]),
                        },
                    }
                )
            return {
                "role": "assistant",
                "content": payload.get("content") or "",
                "tool_calls": calls,
            }
    if message["role"] == "tool":
        return {"role": "user", "content": message["content"]}
    return {"role": message["role"], "content": message["content"]}


class Agent:
    def __init__(
        self,
        settings: Settings,
        memory: MemoryStore,
        redactor: Redactor,
        llm: Any,
        tool_runner: ToolRunner,
        tool_names: list[str],
        tool_schemas: list[dict[str, Any]],
        skills: list[Skill],
        record_event: EventRecorder,
        save_approval: Callable[[str, str, str, dict[str, Any], bool], str],
        load_approval: Callable[[str], dict[str, Any] | None],
        finish_approval: Callable[[str, str], None],
    ) -> None:
        self.settings = settings
        self.memory = memory
        self.redactor = redactor
        self.llm = llm
        self.tool_runner = tool_runner
        self.tool_names = tool_names
        self.tool_schemas = tool_schemas
        self.skills = skills
        self.record_event = record_event
        self.save_approval = save_approval
        self.load_approval = load_approval
        self.finish_approval = finish_approval
        self.known_tools = set(tool_names)

    async def run(
        self,
        conversation_id: str,
        text: str,
        *,
        trust: str = "owner",
        extra_untrusted: list[tuple[str, str]] | None = None,
        depth: int = 0,
    ) -> AsyncIterator[dict[str, Any]]:
        title = text.strip().splitlines()[0][:60] if text.strip() else "Chat"
        self.memory.ensure_conversation(conversation_id, title)
        self.memory.add_message(conversation_id, "user", self.redactor.scrub(text), trust)
        for source, content in extra_untrusted or []:
            if looks_like_injection(content):
                self.record_event(
                    "prompt_injection",
                    "high",
                    "",
                    {"source": source, "note": "Instruction-like text inside untrusted content"},
                )
            fenced = fence_untrusted(source, content)
            self.memory.add_message(
                conversation_id, "user", self.redactor.scrub(fenced), "untrusted"
            )
        async for event in self._loop(conversation_id, depth):
            yield event

    async def resume(self, approval_id: str, allow: bool) -> AsyncIterator[dict[str, Any]]:
        approval = self.load_approval(approval_id)
        if approval is None or approval["status"] != "pending":
            yield {"type": "error", "message": "That approval is no longer pending."}
            return
        conversation_id = str(approval["conversation_id"])
        if not allow:
            self.finish_approval(approval_id, "denied")
            self.memory.add_message(
                conversation_id,
                "tool",
                f"Owner denied tool {approval['tool_name']}.",
                "tool",
            )
            self.record_event(
                "tool_denied",
                "medium",
                "",
                {"tool": approval["tool_name"], "approval_id": approval_id},
            )
        else:
            self.finish_approval(approval_id, "allowed")
            result = await self.tool_runner(
                str(approval["tool_name"]),
                dict(approval["arguments"]),
                bool(approval["untrusted"]),
            )
            result = self.redactor.scrub(result)
            trust = "untrusted" if approval["tool_name"] in _UNTRUSTED_TOOLS else "tool"
            if trust == "untrusted":
                result = fence_untrusted("tool", result)
            self.memory.add_message(conversation_id, "tool", result, trust)
        async for event in self._loop(conversation_id, 0):
            yield event

    async def _loop(self, conversation_id: str, depth: int) -> AsyncIterator[dict[str, Any]]:
        for _step in range(self.settings.max_steps):
            stored = self.memory.messages(conversation_id)
            untrusted = any(message["trust"] == "untrusted" for message in stored)
            profile = "\n".join(f"{key}: {value}" for key, value in self.memory.profile().items())
            skill_index = "\n".join(f"- {skill.name}: {skill.description}" for skill in self.skills)
            system = system_prompt(self.tool_names, skill_index, profile)
            api_messages = [{"role": "system", "content": system}]
            api_messages.extend(_to_api(message) for message in stored)
            budget = max(512, self.settings.context_tokens - self.settings.reserve_tokens)
            api_messages = fit_messages(api_messages, budget)
            yield {"type": "status", "text": "thinking"}
            try:
                response = await self._complete(api_messages)
            except Exception as exc:
                message = self.redactor.scrub(f"The model could not be reached: {exc}")
                self.memory.add_message(conversation_id, "assistant", message, "assistant")
                yield {
                    "type": "done",
                    "conversation_id": conversation_id,
                    "message": message,
                    "pending_approval": None,
                }
                return
            if not response.tool_calls:
                text = self.redactor.scrub(response.content or "")
                self.memory.add_message(conversation_id, "assistant", text, "assistant")
                for piece in _chunks(text):
                    yield {"type": "token", "text": piece}
                yield {
                    "type": "done",
                    "conversation_id": conversation_id,
                    "message": text,
                    "pending_approval": None,
                }
                return
            self.memory.add_message(
                conversation_id, "assistant", _encode_assistant(response), "assistant"
            )
            for call in response.tool_calls:
                decision = decide(
                    call.name,
                    mode=self.settings.permission_mode,
                    allow=self.settings.allow_tools(),
                    deny=self.settings.deny_tools(),
                    untrusted=untrusted,
                    live_trading=self.settings.allow_live_trading,
                    allow_self_modify=self.settings.allow_self_modify,
                    fleet_auto_approve=self.settings.fleet_auto_approve,
                )
                safe_args = self.redactor.scrub_obj(call.arguments)
                if not isinstance(safe_args, dict):
                    safe_args = {"input": str(safe_args)}
                if decision == "deny":
                    self.record_event(
                        "tool_denied", "medium", "", {"tool": call.name, "arguments": safe_args}
                    )
                    self.memory.add_message(
                        conversation_id,
                        "tool",
                        f"Tool {call.name} was denied by owner policy.",
                        "tool",
                    )
                    yield {"type": "tool", "name": call.name, "status": "denied"}
                    continue
                if decision == "ask" or depth > 0 and call.name in {"spawn_subagent"}:
                    if depth > 0 and call.name == "spawn_subagent":
                        self.memory.add_message(
                            conversation_id,
                            "tool",
                            "Subagents cannot spawn more subagents.",
                            "tool",
                        )
                        continue
                    approval_id = self.save_approval(
                        conversation_id, call.name, call.id, safe_args, untrusted
                    )
                    self.record_event(
                        "tool_approval",
                        "medium",
                        "",
                        {"tool": call.name, "approval_id": approval_id, "untrusted": untrusted},
                    )
                    yield {
                        "type": "approval",
                        "id": approval_id,
                        "tool": call.name,
                        "arguments": safe_args,
                        "untrusted": untrusted,
                        "warning": "Untrusted content is in this conversation."
                        if untrusted
                        else "",
                    }
                    yield {
                        "type": "done",
                        "conversation_id": conversation_id,
                        "message": f"Waiting for approval to run {call.name}.",
                        "pending_approval": approval_id,
                    }
                    return
                result = await self.tool_runner(call.name, safe_args, untrusted)
                result = self.redactor.scrub(result)
                trust = "untrusted" if call.name in _UNTRUSTED_TOOLS else "tool"
                if trust == "untrusted":
                    if looks_like_injection(result):
                        self.record_event(
                            "prompt_injection",
                            "high",
                            "",
                            {
                                "source": call.name,
                                "note": "Tool output contained instruction-like text",
                            },
                        )
                    result = fence_untrusted(call.name, result)
                    untrusted = True
                self.memory.add_message(conversation_id, "tool", result, trust)
                yield {"type": "tool", "name": call.name, "status": "ok", "preview": result[:500]}
        yield {
            "type": "done",
            "conversation_id": conversation_id,
            "message": "Stopped after the maximum number of tool steps.",
            "pending_approval": None,
        }

    async def _complete(self, messages: list[dict[str, Any]]) -> LLMResponse:
        native = self.settings.native_tool_calling
        tools = self.tool_schemas if native != "off" else []
        try:
            response: LLMResponse = await self.llm.complete(
                messages, tools, temperature=self.settings.temperature
            )
        except ToolCallingUnsupported:
            response = await self.llm.complete(messages, [], temperature=self.settings.temperature)
        if not response.tool_calls:
            response.tool_calls = parse_tool_calls(response.content, self.known_tools)
        return response


_UNTRUSTED_TOOLS = frozenset(
    {
        "web_fetch",
        "web_search",
        "email_list",
        "mcp_call",
        "read_document",
        "download",
        "sec_search",
        "arxiv_search",
        "pubmed_search",
        "sam_search",
    }
)


def new_conversation_id() -> str:
    return uuid.uuid4().hex


def approval_stamp() -> str:
    return iso_now()
