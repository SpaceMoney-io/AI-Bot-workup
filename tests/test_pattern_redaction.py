from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import os
import smtplib
import time
from collections.abc import AsyncIterator, Callable, Iterator
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from aibot import redaction, toolbox
from aibot.config import Settings
from aibot.crypto import AesGcmCipher
from aibot.inspector.engine import Inspector
from aibot.inspector.heuristics import Hit
from aibot.llm.types import LLMResponse, ToolCall
from aibot.redaction import REDACTED, Redactor
from aibot.runtime import Runtime
from tests.conftest import auth_headers, enroll


def _secret() -> str:
    return "".join(["Qx7", "vN2", "/", "Lm9", "+", "Rt4", "Wz8", "=="])


def _plain() -> str:
    return "".join(["Qx7", "vN2", "Lm9", "Rt4", "Wz8"])


def _webhook_host(index: int = 0) -> str:
    return "".join(["disc", "ord", "app" if index else "", ".", "com"])


def _cases() -> list[tuple[str, str]]:
    secret = _secret()
    plain = _plain()
    cases: list[tuple[str, str]] = []
    for host in (_webhook_host(0), _webhook_host(1)):
        for version in ("", "/v10"):
            url = "https://" + host + "/api" + version + "/webhooks/" + "123" + "456" + "/" + plain
            cases.append((url, plain))
    for scheme in ("Shared" + "Key", "Shared" + "KeyLite"):
        cases.append((scheme + " " + "acct" + ":" + secret, secret))
    for scheme in ("Bearer", "bearer", "BEARER", "bEaReR", "Basic", "basic", "BASIC", "bAsIc"):
        cases.append((scheme + " " + secret, secret))
    for prefix in ("AK", "AS"):
        access = prefix + "IA" + "Q7X2" + "M9P4" + "R8T3" + "W6Z5"
        cases.append((access, access))
    for name in ("key", "token", "secret", "password"):
        cases.append((name + "=" + secret, secret))
    encoded = [
        base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")
        for part in ({"alg": "HS256", "typ": "JWT"}, {"sub": plain})
    ]
    jwt = ".".join([encoded[0], encoded[1], plain])
    cases.append((jwt, jwt))
    return cases


CASE_COUNT = len(_cases())


def _combined() -> str:
    return " | ".join(value for value, _ in _cases())


def _assert_clean(output: object) -> None:
    rendered = output if isinstance(output, str) else json.dumps(output, default=str)
    for _, secret in _cases():
        assert secret not in rendered
    assert _plain() not in rendered
    assert REDACTED in rendered


@pytest.mark.parametrize("index", range(CASE_COUNT))
def test_unregistered_patterns_are_redacted(index: int) -> None:
    value, secret = _cases()[index]
    redactor = Redactor()
    output = redactor.scrub("before " + value + " after end")
    assert secret not in output
    assert REDACTED in output
    assert output.startswith("before ")
    assert output.endswith(" end")
    assert redactor.scrub(output) == output


@pytest.mark.parametrize("index", range(CASE_COUNT))
def test_config_redacts_unregistered_patterns(settings: Settings, index: int) -> None:
    value, secret = _cases()[index]
    configured = "".join(["configured", "-", "private", "value"])
    settings = settings.model_copy(
        update={
            "model": "before " + value,
            "base_url": "prefix " + configured,
            "api_key": configured,
        }
    )
    output = settings.redacted()
    assert secret not in json.dumps(output)
    assert configured not in json.dumps(output)
    assert output["api_key"] == "***"
    assert output["proxy_origin_secret"] == ""
    assert settings.model == "before " + value


def test_registered_secrets_remain_redacted() -> None:
    redactor = Redactor()
    known = "".join(["known", "-", "private", "-", "value"])
    overlapping = "".join(["overlap", "private", " Bearer"])
    redactor.add(known)
    redactor.add(overlapping)
    output = redactor.scrub(
        known + " " + overlapping + " " + _secret() + " " + "Bearer " + _secret()
    )
    assert known not in output
    assert "overlapprivate" not in output
    assert _secret() not in output
    redactor.clear_group("default")
    assert redactor.scrub(known) == known


@pytest.mark.parametrize("scheme", ["Bearer", "Basic", "bEaReR", "bAsIc"])
@pytest.mark.parametrize("marker", ["[redacted]", "[redacted]]", "[REDACTED]"])
def test_auth_scanning_continues_after_markers(scheme: str, marker: str) -> None:
    first = _secret()
    second = "".join(["Second", "/", "Value", "+", "Part", "="])
    text = "id/" + scheme + " " + marker + " " + first + " " + scheme + " " + second + " end"
    output = Redactor().scrub(text)
    assert first not in output
    assert second not in output
    assert output == "id/" + REDACTED + " " + REDACTED + " end"


def test_quoted_assignments_and_harmless_text() -> None:
    redactor = Redactor()
    first, second = _plain(), _secret()
    output = redactor.scrub('password="' + first + " " + second + '" token=' + first + "&next=ok")
    assert first not in output
    assert second not in output
    assert output.endswith("&next=ok")
    assert redactor.scrub("hello world") == "hello world"
    assert redactor.scrub("") == ""
    assert redactor.scrub("visit www.example.com today") == "visit www.example.com today"
    assert redactor.scrub('{"a": 1, "b": ["hello"]}') == '{"a": 1, "b": ["hello"]}'


def test_unsigned_jwt() -> None:
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(_plain().encode()).decode().rstrip("=")
    jwt = header + "." + payload + "."
    assert Redactor().scrub("value " + jwt) == "value " + REDACTED


def _repeat(unit: str) -> str:
    size = 64 * 1024
    return (unit * (size // len(unit) + 1))[:size]


HOST = _webhook_host()
ADVERSARIAL: dict[str, list[str]] = {
    "_scan_webhooks": [
        HOST + "/api/v",
        HOST + "/api/webhooks/",
        HOST + "/api/v123/" + "webhooks/123/!",
        HOST + "/api/webhooks/" + "1" * 100,
    ],
    "_scan_shared_keys": [
        "SharedKey ",
        "SharedKeyLite " + "a" * 50,
        "SharedKey acct:[redacted] ",
        "SharedKeySharedKeyLite:",
    ],
    "_scan_auth": [
        "Bearer ",
        "Basic [redacted]] ",
        "bEaReR/",
        "Basic" + " " * 100,
    ],
    "_scan_access_keys": ["AKIA", "ASIA" + "A" * 10 + "!", "A", "AKIA" + "Q" * 16],
    "_scan_assignments": [
        "key=",
        "token ",
        'password="',
        "secret='\\",
        '"key" : ',
        "password=" + " " * 100,
    ],
    "_scan_jwts": ["eyJ", "eyJaaa.", "eyJaaa.bbb.", ".", "eyJaaa.bbb.ccc/"],
}


@pytest.mark.parametrize("scanner_name", list(ADVERSARIAL))
def test_scanners_handle_64kb_adversarial_input(
    scanner_name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    scanner: Callable[[str], list[tuple[int, int]]] = getattr(redaction, scanner_name)
    timings: list[float] = []
    for unit in ADVERSARIAL[scanner_name]:
        text = _repeat(unit)
        started = time.perf_counter()
        scanner(text)
        timings.append((time.perf_counter() - started) * 1000)
    with capsys.disabled():
        print(scanner_name + ": " + ", ".join(f"{value:.2f} ms" for value in timings))
    assert max(timings) < 2000


class Scripted:
    def __init__(self, responses: list[LLMResponse] | None = None, error: str = "") -> None:
        self.responses = list(responses or [])
        self.error = error

    async def complete(
        self,
        messages: list[object],
        tools: list[object] | None = None,
        temperature: float = 0.2,
    ) -> LLMResponse:
        if self.error:
            raise RuntimeError(self.error)
        if self.responses:
            return self.responses.pop(0)
        return LLMResponse(content="done")


@pytest.fixture
def runtime(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> Iterator[Runtime]:
    monkeypatch.setattr(logging.Logger, "handle", logging.Logger.handle)
    monkeypatch.setattr(redaction, "_ACTIVE", redaction._ACTIVE)
    monkeypatch.setattr(redaction, "_PATCHED", redaction._PATCHED)
    rt = Runtime(settings, llm=Scripted())
    rt.field_cipher.unlock(os.urandom(32))
    try:
        yield rt
    finally:
        rt.close()


@pytest.mark.parametrize("kind", ["plain", "tuple", "dict", "split", "exception"])
def test_logging_redacts_patterns(runtime: Runtime, kind: str) -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger = logging.Logger("redaction-regression", level=logging.INFO)
    logger.addHandler(handler)
    if kind == "plain":
        logger.info(_combined())
    elif kind == "tuple":
        logger.info("output %s", _combined())
    elif kind == "dict":
        logger.info("output %(value)s", {"value": _combined()})
    elif kind == "split":
        logger.info("Authorization: %s %s", "Bearer", _secret())
    else:
        logger.error("failed %s", RuntimeError(_combined()))
    output = stream.getvalue()
    if kind == "split":
        assert _secret() not in output
        assert REDACTED in output
    else:
        _assert_clean(output)


def _collect(iterator: AsyncIterator[dict[str, Any]]) -> list[dict[str, Any]]:
    async def run() -> list[dict[str, Any]]:
        return [event async for event in iterator]

    return asyncio.run(run())


def _capture_messages(runtime: Runtime, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    captured: list[str] = []
    original = runtime.memory.add_message

    def add(conversation_id: str, role: str, content: str, trust: str) -> None:
        captured.append(content)
        original(conversation_id, role, content, trust)

    monkeypatch.setattr(runtime.memory, "add_message", add)
    return captured


@pytest.mark.parametrize(
    "path",
    [
        "user",
        "untrusted",
        "model_error",
        "model_response",
        "tool_approval",
        "tool_result",
        "resume",
    ],
)
def test_agent_paths_redact(runtime: Runtime, monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    captured = _capture_messages(runtime, monkeypatch)
    value = _combined()

    async def tool_runner(name: str, arguments: dict[str, Any], untrusted: bool) -> str:
        return value

    runtime.agent.tool_runner = tool_runner
    if path == "user":
        events = _collect(runtime.agent.run("conv", "hello\n" + value))
    elif path == "untrusted":
        events = _collect(runtime.agent.run("conv", "hello", extra_untrusted=[("web", value)]))
    elif path == "model_error":
        runtime.agent.llm = Scripted(error=value)
        events = _collect(runtime.agent.run("conv", "hello"))
        _assert_clean(events[-1]["message"])
    elif path == "model_response":
        runtime.agent.llm = Scripted([LLMResponse(content=value)])
        events = _collect(runtime.agent.run("conv", "hello"))
        _assert_clean(events[-1]["message"])
    elif path == "tool_approval":
        runtime.agent.llm = Scripted(
            [
                LLMResponse(
                    content=value,
                    tool_calls=[ToolCall(id="1", name="file_write", arguments={"content": value})],
                )
            ]
        )
        events = _collect(runtime.agent.run("conv", "hello"))
        approval = next(event for event in events if event["type"] == "approval")
        _assert_clean(approval["arguments"])
        stored = runtime.load_approval(approval["id"])
        assert stored is not None
        _assert_clean(stored["arguments"])
        assistant = next(m for m in runtime.memory.messages("conv") if m["role"] == "assistant")
        _assert_clean(json.loads(assistant["content"]))
        return
    elif path == "tool_result":
        runtime.agent.llm = Scripted(
            [LLMResponse(tool_calls=[ToolCall(id="1", name="file_read", arguments={})])]
        )
        events = _collect(runtime.agent.run("conv", "hello"))
        tool = next(event for event in events if event["type"] == "tool")
        assert tool["status"] == "ok"
        assert REDACTED in tool["preview"]
    else:
        runtime.memory.ensure_conversation("conv", "hello")
        approval_id = runtime.save_approval("conv", "file_read", "1", {}, False)
        events = _collect(runtime.agent.resume(approval_id, True))
    _assert_clean([message for message in captured if message != "hello"])
    _assert_clean([message["content"] for message in runtime.memory.messages("conv")])
    rendered = json.dumps(events)
    assert _plain() not in rendered
    assert _secret() not in rendered


def test_runtime_tool_results_and_errors_are_redacted(runtime: Runtime) -> None:
    async def success(ctx: toolbox.ToolContext, args: dict[str, Any]) -> str:
        return _combined()

    async def failure(ctx: toolbox.ToolContext, args: dict[str, Any]) -> str:
        raise RuntimeError(_combined())

    runtime._handlers["success"] = success
    runtime._handlers["failure"] = failure
    _assert_clean(asyncio.run(runtime.run_tool("success", {}, False)))
    _assert_clean(asyncio.run(runtime.run_tool("failure", {}, False)))


@pytest.mark.parametrize("structured", [False, True])
def test_audit_redacts_patterns(runtime: Runtime, structured: bool) -> None:
    detail: dict[str, Any] | str = (
        {"nested": [_combined(), {"password": _plain()}]} if structured else _combined()
    )
    digest = runtime.audit.record("owner", "test", "", detail)
    entry = runtime.audit.by_hash(digest)
    assert entry is not None
    _assert_clean(entry["detail"])
    if structured:
        decoded = json.loads(entry["detail"])
        assert decoded["nested"][1]["password"] == REDACTED


def test_nested_objects_are_redacted() -> None:
    output = Redactor().scrub_obj({"items": [_combined(), {"value": _combined()}, 3]})
    _assert_clean(output)


@pytest.mark.parametrize("kind", ["message", "journal", "document", "profile", "fact"])
def test_memory_redacts_patterns(runtime: Runtime, kind: str) -> None:
    memory = runtime.memory
    value = _combined()
    if kind == "profile":
        assert memory.set_profile("name", value) is not None
        assert memory.profile() == {}
        return
    if kind == "fact":
        assert memory.add_fact(value) is not None
        assert runtime.db.query("SELECT * FROM facts") == []
        return
    if kind == "message":
        memory.ensure_conversation("conv", "title")
        memory.add_message("conv", "user", value, "owner")
        table = "messages"
        column = "content_enc"
    elif kind == "journal":
        memory.add_journal(value)
        table = "journal"
        column = "body_enc"
    else:
        memory.add_document("title", value)
        table = "documents"
        column = "content_enc"
    rows = runtime.db.query(f"SELECT {column} FROM {table}")
    assert len(rows) == 1
    _assert_clean(runtime.field_cipher.decrypt(str(rows[0][column])))


def test_inspector_redacts_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aibot.inspector import engine

    monkeypatch.setattr(
        engine, "checksum_hits", lambda *args, **kwargs: [Hit("test", "info", _combined())]
    )
    instance = Inspector(
        quarantine_dir=tmp_path / "quarantine",
        cipher=AesGcmCipher(os.urandom(32)),
        redactor=Redactor(),
    )
    report = instance.inspect_bytes(b"hello", filename="hello.txt")
    finding = next(item for item in report["findings"] if item["check"] == "test")
    _assert_clean(finding["message"])
    path = tmp_path / "hello.txt"
    path.write_bytes(b"hello")
    report = instance.inspect_path(path)
    finding = next(item for item in report["findings"] if item["check"] == "test")
    _assert_clean(finding["message"])


@pytest.mark.parametrize("method", ["get", "put"])
def test_settings_api_redacts_patterns(client: TestClient, method: str) -> None:
    token = enroll(client)
    if method == "put":
        response = client.put(
            "/api/settings",
            json={"model": _combined()},
            headers=auth_headers(token),
        )
    else:
        initial = client.put(
            "/api/settings",
            json={"model": _combined()},
            headers=auth_headers(token),
        )
        assert initial.status_code == 200, initial.text
        response = client.get("/api/settings", headers=auth_headers(token))
    assert response.status_code == 200, response.text
    output = response.json()["settings"]["model"]
    for _, secret in _cases():
        assert secret not in output
    assert "***" in output


def test_scheduled_post_is_redacted(runtime: Runtime) -> None:
    asyncio.run(toolbox._schedule_post(runtime.tool_context, {"text": _combined()}))
    rows = runtime.db.query("SELECT body_enc FROM scheduled_posts")
    assert len(rows) == 1
    _assert_clean(runtime.field_cipher.decrypt(str(rows[0]["body_enc"])))


def test_email_body_is_redacted(runtime: Runtime, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[EmailMessage] = []

    class FakeSMTP:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> FakeSMTP:
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def starttls(self) -> None:
            pass

        def login(self, *args: Any) -> None:
            pass

        def send_message(self, message: EmailMessage) -> None:
            sent.append(message)

    monkeypatch.setenv("SMTP_HOST", "smtp.invalid")
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    result = asyncio.run(
        toolbox._email_send(
            runtime.tool_context,
            {"to": "user@example.invalid", "subject": "test", "body": _combined()},
        )
    )
    assert result == "Email sent."
    assert len(sent) == 1
    _assert_clean(sent[0].get_content())


@pytest.mark.parametrize("fail", [False, True])
def test_subagent_result_is_redacted(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch, fail: bool
) -> None:
    class FakeAgent:
        async def run(
            self, conversation: str, goal: str, depth: int = 0
        ) -> AsyncIterator[dict[str, Any]]:
            if fail:
                raise RuntimeError(_combined())
            yield {"type": "done", "message": _combined()}

    monkeypatch.setattr(runtime.tool_context, "agent", FakeAgent())

    async def run() -> None:
        await toolbox._spawn(runtime.tool_context, {"goal": "test"})
        await asyncio.gather(*list(runtime.tool_context.background))

    asyncio.run(run())
    rows = runtime.db.query("SELECT status, result_enc FROM tasks")
    assert len(rows) == 1
    assert rows[0]["status"] == ("failed" if fail else "done")
    _assert_clean(runtime.field_cipher.decrypt(str(rows[0]["result_enc"])))


def test_exchange_response_is_redacted(runtime: Runtime, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KRAKEN_API_KEY", "test")
    monkeypatch.setenv("KRAKEN_API_SECRET", "test")
    runtime.tool_context.settings.allow_live_trading = True
    monkeypatch.setattr(toolbox, "_kraken_sign", lambda *args: "signature")
    original_client = httpx.AsyncClient

    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=_combined())

    def client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        return original_client(transport=httpx.MockTransport(respond))

    monkeypatch.setattr(httpx, "AsyncClient", client)
    result = asyncio.run(
        toolbox._live_order(
            runtime.tool_context,
            {"confirm_live": "PLACE", "dry_run": False},
        )
    )
    _assert_clean(result)
