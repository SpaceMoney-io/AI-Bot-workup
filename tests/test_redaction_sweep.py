from __future__ import annotations

import io
import json
import logging
import os
import traceback
from pathlib import Path
from urllib.parse import quote

import pytest
from typer.testing import CliRunner

from aibot.config import Settings
from aibot.crypto import AesGcmCipher
from aibot.inspector.engine import Inspector
from aibot.redaction import REDACTED, Redactor
from aibot.runtime import Runtime


def _discord_token() -> str:
    return "".join(
        [
            "aB3dE5fG7hI9",
            "jK1lM3nO5pQ7",
            "rS9tU1vW3xY5",
            "zA7bC9dE1fG3",
            "hI5jK7lM9nO1",
            "pQ3rS5tU",
        ]
    )


def _b64ish(n: int, seed: str) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    out = []
    x = sum(ord(c) for c in seed) + 17
    for i in range(n):
        x = (x * 33 + i * 7 + 11) % 1000003
        out.append(alphabet[x % len(alphabet)])
    return "".join(out)


def _aws_secret() -> str:
    return "".join(
        ["wJal", "rXUt", "nFEM", "I", "/", "K7MD", "ENG", "/", "bPx", "Rfi", "CY", "EXAMPLE", "KEY"]
    )


def _webhook_url(token: str, host: str = "discord.com", version: str = "") -> str:
    return "https://" + host + "/api" + version + "/webhooks/" + "112233445566778899" + "/" + token


def _encode_slashes(url: str, kind: str) -> str:
    if kind == "pct":
        return quote(url, safe="")
    if kind == "pct2":
        return quote(quote(url, safe=""), safe="")
    if kind == "u002f":
        return url.replace("/", "\\u002F")
    if kind == "slash":
        return url.replace("/", "\\/")
    if kind == "hexent":
        return url.replace("/", "&#x2F;")
    if kind == "decent":
        return url.replace("/", "&#47;")
    return url


def _fragments(secret: str) -> list[str]:
    found = []
    if len(secret) < 4:
        return [secret] if secret else []
    for i in range(len(secret) - 3):
        found.append(secret[i : i + 4])
    return found


def _leaked(output: str, secrets: list[str]) -> list[str]:
    leaks = []
    for secret in secrets:
        if not secret:
            continue
        if secret in output:
            leaks.append(secret)
            continue
        for frag in _fragments(secret):
            if frag in output and frag not in REDACTED and frag not in "***":
                leaks.append(frag)
                break
    return leaks


def _cases() -> list[tuple[str, str, list[str]]]:
    token = _discord_token()
    cases: list[tuple[str, str, list[str]]] = []

    def add(name: str, text: str, secrets: list[str]) -> None:
        cases.append((name, text, secrets))

    base = _webhook_url(token)
    add("discord-plain", base, [token])
    add("discord-trailing-dot", _webhook_url(token, "discord.com."), [token])
    add("discord-app", _webhook_url(token, "discordapp.com"), [token])
    add("discord-v10", _webhook_url(token, "discord.com", "/v10"), [token])
    for kind in ("pct", "pct2", "u002f", "slash", "hexent", "decent"):
        add("discord-" + kind, _encode_slashes(base, kind), [token])
        add(
            "discord-query-" + kind,
            "https://example.test/cb?dest=" + _encode_slashes(base, kind),
            [token],
        )
    add("discord-query-plain", "https://example.test/cb?dest=" + base, [token])

    slack_token = "".join(["Slack", "Hook", "Token", "9", "Zx8", "Yw7", "Vu6", "Ts5", "Rq4"])
    slack = (
        "https://hooks.slack.com/services/" + "T00000000" + "/" + "B00000000" + "/" + slack_token
    )
    add("slack-plain", slack, [slack_token])

    teams_token = "".join(["Teams", "Hook", "Token", "8", "Ab7", "Cd6", "Ef5", "Gh4", "Ij3", "Kl2"])
    teams = (
        "https://example."
        + "webhook."
        + "office.com"
        + "/webhookb2/"
        + "guid"
        + "/"
        + "IncomingWebhook"
        + "/"
        + teams_token
        + "/"
        + "guid2"
    )
    add("teams-webhook", teams, [teams_token])
    outlook = (
        "https://outlook.office.com/webhook/"
        + "guid@guid"
        + "/IncomingWebhook/"
        + teams_token
        + "/"
        + "guid2"
    )
    add("teams-outlook", outlook, [teams_token])

    sig = "".join(["Ab3/", "Cd6+", "Ef9=", "Gh2/", "Ij5+", "Kl8=", "Mn1Z"])
    account = "acct"
    for scheme in ("SharedKey", "SharedKeyLite", "sharedkey", "SHAREDKEYLITE"):
        add(scheme + "-plain", scheme + " " + account + ":" + sig, [sig])
        add(scheme + "-quoted", scheme + ' "' + account + '":' + sig, [sig])
        add(scheme + "-space-colon", scheme + " " + account + ": " + sig, [sig])
        add(scheme + "-pct20", scheme + "%20" + account + ":" + sig, [sig])
        add(scheme + "-plus", scheme + "+" + account + ":" + sig, [sig])
        add(scheme + "-u003a", scheme + " " + account + "\\u003A" + sig, [sig])

    cred = "".join(["Q7xK", "9mP2", "/", "Lm4+", "Rt8=", "Wz1Y", "Bn6V"])
    for scheme in (
        "Bearer",
        "bearer",
        "BEARER",
        "Basic",
        "basic",
        "Digest",
        "digest",
        "Negotiate",
        "NEGOTIATE",
        "Token",
        "token",
        "ApiKey",
        "apikey",
        "APIKEY",
    ):
        if scheme.lower() == "digest":
            value = (
                scheme + ' username="svc", realm="r", nonce="n", uri="/", response="' + cred + '"'
            )
            add(scheme + "-auth", value, [cred])
        else:
            add(scheme + "-auth", scheme + " " + cred, [cred])
        add(scheme + "-json", json.dumps({"authorization": scheme + " " + cred}), [cred])

    gh = "ghp_" + _b64ish(36, "ghp")
    add("github-ghp", gh, [gh])
    for prefix in ("gho_", "ghu_", "ghs_", "ghr_"):
        item = prefix + _b64ish(36, prefix)
        add("github-" + prefix, item, [item])
    pat = "github_pat_" + _b64ish(22, "pat") + "_" + _b64ish(59, "pat2")
    add("github-pat", pat, [pat])

    openai = "sk-" + _b64ish(40, "openai")
    add("openai", openai, [openai])
    anthropic = "sk-ant-" + _b64ish(40, "anthropic")
    add("anthropic", anthropic, [anthropic])
    for prefix in ("xoxb-", "xoxp-", "xoxa-"):
        item = prefix + _b64ish(24, prefix) + "-" + _b64ish(24, prefix + "b")
        add("slack-" + prefix, item, [item])
    google = "AIza" + _b64ish(35, "google")
    add("google", google, [google])

    pem_body = _b64ish(64, "pem")
    pem = (
        "-" * 5
        + "BEGIN "
        + "PRIVATE KEY"
        + "-" * 5
        + chr(10)
        + pem_body
        + chr(10)
        + "-" * 5
        + "END "
        + "PRIVATE KEY"
        + "-" * 5
    )
    add("pem", pem, [pem_body])

    aws = _aws_secret()
    add("aws-secret", "secret " + aws, [aws])
    add("aws-secret-path", "https://example.test/path/" + aws + "/end", [aws])
    akia = "AKIA" + "Q7X2M9P4R8T3W6Z5"
    add("aws-akia", akia, [akia])
    asia = "ASIA" + "Q7X2M9P4R8T3W6Z5"
    add("aws-asia", asia, [asia])

    sas = "".join(["Sas", "Sig", "9/", "Ab+", "Cd=", "Ef8", "Gh7"])
    add("sas-sig", "https://acct.example.test/blob?sv=2020&sig=" + sas + "&se=1", [sas])

    user_pass = "".join(["Url", "Pass", "9", "Xy8", "Zw7"])
    add("userinfo", "https://user:" + user_pass + "@example.test/path", [user_pass])

    labeled = "".join(["Label", "Secret", "9", "Qw8", "Er7"])
    for label in ("password", "x-api-key", "api_key", "authorization"):
        add(label + "-colon", label + ": " + labeled, [labeled])
        add(label + "-eq", label + "=" + labeled, [labeled])
        add(label + "-yaml", label + ": " + labeled, [labeled])

    return cases


CONTEXTS = (
    "plain",
    "url-query",
    "log",
    "json",
    "exception",
    "traceback",
    "dict-key",
    "dict-value",
)


def _place(context: str, text: str) -> object:
    if context == "plain":
        return text
    if context == "url-query":
        if any(mark in text for mark in ("%", "\\u", "&#", "\\/")):
            return "https://example.test/cb?dest=" + text
        return "https://example.test/cb?value=" + quote(text, safe="")
    if context == "log":
        return "2026-12-31 09:00:00 INFO event " + text
    if context == "json":
        return json.dumps({"note": text})
    if context == "exception":
        return str(RuntimeError(text))
    if context == "traceback":
        try:
            raise RuntimeError(text)
        except RuntimeError:
            return traceback.format_exc()
    if context == "dict-key":
        return {text: "seen"}
    if context == "dict-value":
        return {"note": text}
    raise AssertionError(context)


def _render(value: object) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, default=str)


MATRIX = [
    (name, text, secrets, context) for name, text, secrets in _cases() for context in CONTEXTS
]


@pytest.mark.parametrize(
    "name,text,secrets,context", MATRIX, ids=[f"{n}:{c}" for n, _, _, c in MATRIX]
)
def test_probe_matrix(name: str, text: str, secrets: list[str], context: str) -> None:
    placed = _place(context, text)
    redactor = Redactor()
    if isinstance(placed, dict):
        output = redactor.scrub_obj(placed)
    else:
        output = redactor.scrub(str(placed))
    rendered = _render(output)
    leaks = _leaked(rendered, secrets)
    assert leaks == [], f"{name} {context} leaked {leaks[:3]} in {rendered[:300]}"


def test_probe_matrix_count() -> None:
    assert len(_cases()) >= 40
    assert len(MATRIX) == len(_cases()) * len(CONTEXTS)


UNCHANGED = (
    "Bearer of bad news",
    "Basic plan",
    "Basic authentication is disabled.",
    "monkey",
    "hockey",
    "sort_key",
    "primary_key",
    "monkey = 'banana'",
    '{"monkey": "banana"}',
    "hello world",
    "visit www.example.com today",
)


@pytest.mark.parametrize("text", UNCHANGED)
def test_ordinary_text_unchanged(text: str) -> None:
    assert Redactor().scrub(text) == text


def _text_files(root: Path) -> list[Path]:
    import subprocess

    listed = subprocess.check_output(["git", "ls-files"], cwd=root, text=True).splitlines()
    return [root / item for item in listed]


def test_repo_source_unchanged() -> None:
    root = Path(__file__).resolve().parents[1]
    redactor = Redactor()
    scanned = 0
    changed = []
    for path in _text_files(root):
        data = path.read_bytes()
        if b"\0" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        if redactor.scrub(text) != text:
            changed.append(str(path.relative_to(root)))
    assert changed == [], f"{len(changed)}/{scanned} changed: {changed}"
    assert scanned > 0


def test_doubling_sizes_grow_linearly(capsys: pytest.CaptureFixture[str]) -> None:
    import time

    unit = (
        "Bearer "
        + "A" * 40
        + " discord.com/api/v "
        + "SharedKey "
        + "key="
        + "eyJ"
        + "%2F"
        + "&#x2F;"
    )
    redactor = Redactor()
    sizes = [8, 16, 32, 64, 128]
    timings = []
    for kb in sizes:
        size = kb * 1024
        text = (unit * (size // len(unit) + 1))[:size]
        started = time.perf_counter()
        redactor.scrub(text)
        timings.append((time.perf_counter() - started) * 1000)
    with capsys.disabled():
        print(
            "doubling: "
            + ", ".join(f"{kb}KB={ms:.2f}ms" for kb, ms in zip(sizes, timings, strict=False))
        )
    for prev, cur in zip(timings, timings[1:], strict=False):
        assert cur <= max(prev * 3.0, prev + 8.0)


def _sink_secret() -> str:
    return (
        "https://"
        + "discord.com"
        + "/api/webhooks/"
        + "112233445566778899"
        + "/"
        + _discord_token()
    )


def _runtime(settings: Settings) -> Runtime:
    rt = Runtime(settings)
    rt.field_cipher.unlock(os.urandom(32))
    return rt


def test_log_filter_covers_non_string_and_tracebacks(settings: Settings) -> None:

    rt = _runtime(settings)
    secret = _sink_secret()
    token = _discord_token()
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger = logging.Logger("sink", level=logging.INFO)
    logger.addHandler(handler)
    logger.error(RuntimeError(secret))
    logger.error({"note": secret})
    logger.error([secret])
    logger.error("bad %s", RuntimeError(secret))
    try:
        raise RuntimeError(secret)
    except RuntimeError:
        logger.exception("failed")
    output = stream.getvalue()
    assert token not in output
    assert _leaked(output, [token]) == []
    rt.close()


def test_audit_actor_and_target_are_redacted(settings: Settings) -> None:
    rt = _runtime(settings)
    secret = _sink_secret()
    token = _discord_token()
    rt.audit.record(secret, "note", secret, {"ok": True})
    rows = rt.db.query("SELECT actor, action, target FROM audit_log")
    blob = json.dumps(rows)
    assert token not in blob
    assert _leaked(blob, [token]) == []
    rt.close()


def test_security_events_are_redacted(settings: Settings) -> None:
    rt = _runtime(settings)
    secret = _sink_secret()
    token = _discord_token()
    event_id = rt.anomaly.record_event("probe", "low", "", secret, {"note": secret, secret: "x"})
    row = rt.db.query_one(
        "SELECT summary, detail_enc FROM security_events WHERE id = ?", (event_id,)
    )
    assert row is not None
    summary = str(row["summary"])
    detail = rt.audit_cipher.decrypt(str(row["detail_enc"]))
    assert token not in summary
    assert token not in detail
    assert _leaked(summary + detail, [token]) == []
    rt.close()


def test_titles_are_redacted(settings: Settings) -> None:
    rt = _runtime(settings)
    secret = _sink_secret()
    token = _discord_token()
    rt.memory.ensure_conversation("c1", secret)
    rt.memory.new_conversation(secret)
    titles = [row["title"] for row in rt.memory.list_conversations()]
    blob = json.dumps(titles)
    assert token not in blob
    assert _leaked(blob, [token]) == []
    rt.close()


def test_object_keys_and_sensitive_values() -> None:
    token = _discord_token()
    secret = _sink_secret()
    output = Redactor().scrub_obj(
        {secret: "seen", "password": "short", "nested": {secret: {"token": "abc"}}}
    )
    rendered = json.dumps(output)
    assert token not in rendered
    assert "short" not in rendered
    assert _leaked(rendered, [token]) == []


def test_inspector_filename_is_redacted(tmp_path: Path) -> None:
    token = _discord_token()
    secret = _sink_secret()
    instance = Inspector(
        quarantine_dir=tmp_path / "quarantine",
        cipher=AesGcmCipher(os.urandom(32)),
        redactor=Redactor(),
    )
    report = instance.inspect_bytes(b"hello", filename=secret)
    assert token not in str(report["filename"])
    assert _leaked(str(report["filename"]), [token]) == []


def test_approval_arguments_redact_keys(settings: Settings) -> None:
    rt = _runtime(settings)
    token = _discord_token()
    secret = _sink_secret()
    safe = rt.redactor.scrub_obj({secret: "v", "password": "plain"})
    approval_id = rt.save_approval(
        "c", "file_write", "1", safe if isinstance(safe, dict) else {}, False
    )
    stored = rt.load_approval(approval_id)
    rendered = json.dumps(stored)
    assert token not in rendered
    assert _leaked(rendered, [token]) == []
    rt.close()


def test_cli_doctor_redacts_model(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from aibot.cli import main

    token = _discord_token()
    secret = _sink_secret()
    monkeypatch.setenv("AIBOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AIBOT_WORKSPACE", str(tmp_path / "work"))
    monkeypatch.setenv("AIBOT_MODEL", secret)
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(main, ["doctor"])
    assert token not in result.output
    assert _leaked(result.output, [token]) == []
