"""OpenAI-compatible chat client for Ollama, llama.cpp, LM Studio, vLLM, KoboldCpp, and hosted APIs."""

from __future__ import annotations

import json
from typing import Any

import httpx

from aibot.llm.types import LLMResponse, ToolCall, ToolCallingUnsupported


class OpenAICompatible:
    def __init__(self, base_url: str, api_key: str, model: str, timeout: float = 120) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                f"{self.base_url}/chat/completions",
                headers=self._headers(),
                json=payload,
            )
        if response.status_code == 400 and tools:
            text = response.text.lower()
            if "tool" in text:
                raise ToolCallingUnsupported(response.text[:300])
        response.raise_for_status()
        return _parse_completion(response.json())


def _parse_completion(payload: dict[str, Any]) -> LLMResponse:
    choices = payload.get("choices") or []
    if not choices:
        return LLMResponse(content="")
    message = choices[0].get("message") or {}
    content = message.get("content") or ""
    if isinstance(content, list):
        content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
    calls: list[ToolCall] = []
    for raw in message.get("tool_calls") or []:
        if not isinstance(raw, dict):
            continue
        function = raw.get("function") or {}
        name = function.get("name") or raw.get("name") or ""
        arguments = (
            function.get("arguments") if "arguments" in function else raw.get("arguments", {})
        )
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments) if arguments else {}
            except json.JSONDecodeError:
                arguments = {"input": arguments}
        if not isinstance(arguments, dict):
            arguments = {"input": arguments}
        if name:
            calls.append(
                ToolCall(
                    id=str(raw.get("id") or f"call_{name}"),
                    name=str(name),
                    arguments=arguments,
                )
            )
    return LLMResponse(content=str(content), tool_calls=calls)


class AnthropicClient:
    """Minimal Anthropic Messages client. Used only when provider=anthropic."""

    def __init__(self, api_key: str, model: str, timeout: float = 120) -> None:
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
    ) -> LLMResponse:
        system = "\n".join(
            str(message.get("content", ""))
            for message in messages
            if message.get("role") == "system"
        )
        converted: list[dict[str, Any]] = []
        for message in messages:
            role = message.get("role")
            if role not in {"user", "assistant"}:
                continue
            converted.append({"role": role, "content": str(message.get("content", ""))})
        if not converted:
            converted = [{"role": "user", "content": "Hello"}]
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 2048,
            "temperature": temperature,
            "messages": converted,
        }
        if system:
            payload["system"] = system
        if tools:
            payload["tools"] = [
                {
                    "name": tool["function"]["name"],
                    "description": tool["function"].get("description", ""),
                    "input_schema": tool["function"].get("parameters", {"type": "object"}),
                }
                for tool in tools
            ]
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                "https://api.anthropic.com/v1/messages", headers=headers, json=payload
            )
        response.raise_for_status()
        body = response.json()
        text_parts: list[str] = []
        calls: list[ToolCall] = []
        for block in body.get("content") or []:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text":
                text_parts.append(str(block.get("text", "")))
            elif block.get("type") == "tool_use":
                arguments = block.get("input") or {}
                if not isinstance(arguments, dict):
                    arguments = {"input": arguments}
                calls.append(
                    ToolCall(
                        id=str(block.get("id") or "tool"),
                        name=str(block.get("name") or ""),
                        arguments=arguments,
                    )
                )
        return LLMResponse(content="".join(text_parts), tool_calls=calls)
