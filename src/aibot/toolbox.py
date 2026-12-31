"""Built-in tools. Handlers return text for the model and never include vault secrets."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx

from aibot.config import Settings
from aibot.crypto import AesGcmCipher
from aibot.db import Database
from aibot.inspector.engine import Inspector
from aibot.memory import MemoryStore
from aibot.redaction import Redactor
from aibot.sandbox import SandboxError, resolve_in_root, run_python, run_shell
from aibot.security.ssrf import SSRFError, assert_public_http_url
from aibot.skills import Skill
from aibot.trading import PaperBroker, run_sma_backtest
from aibot.util import iso_now
from aibot.vault import VaultError, VaultService

Handler = Callable[["ToolContext", dict[str, Any]], Awaitable[str]]


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Handler


@dataclass
class ToolContext:
    settings: Settings
    db: Database
    cipher: AesGcmCipher
    redactor: Redactor
    vault: VaultService
    memory: MemoryStore
    inspector: Inspector
    skills: list[Skill]
    background: set[Any]
    record_event: Callable[[str, str, str, dict[str, Any]], None]
    agent: Any = None
    fleet: Any = None


def _obj(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": False,
    }


def _str(description: str) -> dict[str, str]:
    return {"type": "string", "description": description}


async def _shell(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        return run_shell(
            str(args.get("command", "")), ctx.settings.workspace_path, ctx.settings.shell_timeout
        )
    except SandboxError as exc:
        return f"Sandbox blocked the command: {exc}"


async def _python(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        return run_python(
            str(args.get("code", "")), ctx.settings.workspace_path, ctx.settings.python_timeout
        )
    except SandboxError as exc:
        return f"Sandbox blocked the code: {exc}"


async def _file_read(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        path = resolve_in_root(ctx.settings.workspace_path, str(args.get("path", "")))
    except SandboxError as exc:
        return str(exc)
    if not path.is_file():
        return "File not found."
    if path.stat().st_size > 1_000_000:
        return "File is too large to read in one call."
    return path.read_text(encoding="utf-8", errors="replace")[:20000]


async def _file_write(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        path = resolve_in_root(ctx.settings.workspace_path, str(args.get("path", "")))
    except SandboxError as exc:
        return str(exc)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(args.get("content", "")), encoding="utf-8")
    return f"Wrote {path.name} ({path.stat().st_size} bytes)."


async def _file_list(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        path = resolve_in_root(ctx.settings.workspace_path, str(args.get("path", ".")))
    except SandboxError as exc:
        return str(exc)
    if not path.is_dir():
        return "Directory not found."
    names = sorted(item.name for item in path.iterdir())
    return "\n".join(names[:200]) or "(empty)"


async def _file_delete(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        path = resolve_in_root(ctx.settings.workspace_path, str(args.get("path", "")))
    except SandboxError as exc:
        return str(exc)
    if not path.exists():
        return "Nothing to delete."
    if path.is_dir():
        return "Refusing to delete a directory."
    path.unlink()
    return f"Deleted {path.name}."


def _allow_url(ctx: ToolContext, url: str) -> None:
    base = ctx.settings.searxng_url.rstrip("/")
    if base and url.startswith(base):
        return
    comfy = ctx.settings.comfyui_url.rstrip("/")
    if comfy and url.startswith(comfy):
        return
    assert_public_http_url(url)


async def _web_search(ctx: ToolContext, args: dict[str, Any]) -> str:
    query = str(args.get("query", "")).strip()
    if not query:
        return "A query is required."
    provider = ctx.settings.search_provider
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            if provider == "brave" and os.environ.get("BRAVE_API_KEY"):
                response = await client.get(
                    "https://api.search.brave.com/res/v1/web/search",
                    params={"q": query},
                    headers={"X-Subscription-Token": os.environ["BRAVE_API_KEY"]},
                )
                response.raise_for_status()
                results = response.json().get("web", {}).get("results", [])
                lines = [f"{item.get('title')}: {item.get('url')}" for item in results[:5]]
                return "\n".join(lines) or "No results."
            if provider == "tavily" and os.environ.get("TAVILY_API_KEY"):
                response = await client.post(
                    "https://api.tavily.com/search",
                    json={
                        "api_key": os.environ["TAVILY_API_KEY"],
                        "query": query,
                        "max_results": 5,
                    },
                )
                response.raise_for_status()
                results = response.json().get("results", [])
                return (
                    "\n".join(f"{item.get('title')}: {item.get('url')}" for item in results)
                    or "No results."
                )
            url = ctx.settings.searxng_url.rstrip("/") + "/search"
            _allow_url(ctx, url)
            response = await client.get(url, params={"q": query, "format": "json"})
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, SSRFError, json.JSONDecodeError) as exc:
        return f"Search failed: {exc}"
    results = payload.get("results", []) if isinstance(payload, dict) else []
    lines = [f"{item.get('title', '')} — {item.get('url', '')}" for item in results[:6]]
    return "\n".join(lines) or "No results."


async def _web_fetch(ctx: ToolContext, args: dict[str, Any]) -> str:
    url = str(args.get("url", "")).strip()
    try:
        _allow_url(ctx, url)
    except SSRFError as exc:
        ctx.record_event("blocked_network", "high", "", {"url": url, "reason": str(exc)})
        return f"Blocked: {exc}"
    try:
        async with httpx.AsyncClient(timeout=20, follow_redirects=False) as client:
            response = await client.get(url, headers={"User-Agent": ctx.settings.sec_user_agent})
    except httpx.HTTPError as exc:
        return f"Fetch failed: {exc}"
    text = response.text[:15000]
    try:
        from bs4 import BeautifulSoup

        if "html" in response.headers.get("content-type", ""):
            soup = BeautifulSoup(text, "html.parser")
            text = soup.get_text("\n", strip=True)[:15000]
    except Exception:
        text = text[:15000]
    return text or "(empty response)"


async def _download(ctx: ToolContext, args: dict[str, Any]) -> str:
    url = str(args.get("url", "")).strip()
    name = Path(str(args.get("filename", "download.bin"))).name
    try:
        _allow_url(ctx, url)
    except SSRFError as exc:
        ctx.record_event("blocked_network", "high", "", {"url": url, "reason": str(exc)})
        return f"Blocked: {exc}"
    try:
        async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
            response = await client.get(url)
            response.raise_for_status()
            data = response.content
    except httpx.HTTPError as exc:
        return f"Download failed: {exc}"
    downloads = ctx.settings.workspace_path / "downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    dest = downloads / name
    dest.write_bytes(data)
    report = ctx.inspector.inspect_path(dest, source_url=url)
    _store_inspection(ctx, report)
    if report["verdict"] == "Dangerous":
        ctx.record_event(
            "quarantine",
            "high",
            "",
            {"filename": name, "sha256": report["sha256"], "verdict": report["verdict"]},
        )
        return (
            f"Download quarantined as Dangerous. SHA-256 {report['sha256']}. "
            "The file was not executed."
        )
    return f"Saved downloads/{name}. Inspection verdict: {report['verdict']}. SHA-256 {report['sha256']}."


def _store_inspection(ctx: ToolContext, report: dict[str, Any]) -> None:
    ctx.db.execute(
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
            ctx.inspector.cipher.encrypt(json.dumps(report)),
            1 if report["quarantined"] else 0,
        ),
    )


async def _inspect(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        path = resolve_in_root(ctx.settings.workspace_path, str(args.get("path", "")))
    except SandboxError as exc:
        return str(exc)
    expected = str(args.get("expected_sha256", "") or "") or None
    report = ctx.inspector.inspect_path(
        path, expected_sha256=expected, package_name=str(args.get("package_name", ""))
    )
    if ctx.cipher.unlocked:
        _store_inspection(ctx, report)
    if report["verdict"] == "Dangerous":
        ctx.record_event(
            "quarantine", "high", "", {"filename": report["filename"], "sha256": report["sha256"]}
        )
    reasons = "; ".join(item["message"] for item in report["findings"][:8])
    return f"Verdict: {report['verdict']}. SHA-256 {report['sha256']}. {reasons}"


async def _remember(ctx: ToolContext, args: dict[str, Any]) -> str:
    refused = ctx.memory.add_fact(str(args.get("text", "")), "user")
    return refused or "Remembered."


async def _recall(ctx: ToolContext, args: dict[str, Any]) -> str:
    hits = ctx.memory.search(str(args.get("query", "")), limit=6)
    if not hits:
        return "Nothing matched."
    return "\n".join(f"{hit['kind']}: {hit['text'][:300]}" for hit in hits)


async def _journal(ctx: ToolContext, args: dict[str, Any]) -> str:
    ctx.memory.add_journal(str(args.get("text", "")))
    return "Journal entry saved."


async def _load_skill(ctx: ToolContext, args: dict[str, Any]) -> str:
    name = str(args.get("name", "")).strip()
    for skill in ctx.skills:
        if skill.name == name:
            return skill.body[:12000]
    return "Skill not found."


async def _list_skills(ctx: ToolContext, args: dict[str, Any]) -> str:
    del args
    if not ctx.skills:
        return "No skills."
    return "\n".join(f"{skill.name}: {skill.description}" for skill in ctx.skills)


async def _tasks(ctx: ToolContext, args: dict[str, Any]) -> str:
    del args
    rows = ctx.db.query(
        "SELECT id, title, status, updated_at FROM tasks ORDER BY updated_at DESC LIMIT 20"
    )
    if not rows:
        return "No tasks."
    return "\n".join(f"{row['status']} {row['id'][:8]} {row['title']}" for row in rows)


async def _spawn(ctx: ToolContext, args: dict[str, Any]) -> str:
    if ctx.agent is None:
        return "Subagents are not available."
    goal = str(args.get("goal", "")).strip()
    if not goal:
        return "A goal is required."
    task_id = uuid.uuid4().hex
    now = iso_now()
    ctx.db.execute(
        "INSERT INTO tasks (id, title, status, result_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        (task_id, ctx.redactor.scrub(goal)[:160], "running", "", now, now),
    )

    async def _job() -> None:
        parts: list[str] = []
        conversation = "task-" + task_id
        try:
            async for event in ctx.agent.run(conversation, goal, depth=1):
                if event.get("type") == "done":
                    parts.append(str(event.get("message", "")))
            result = ctx.redactor.scrub("\n".join(parts))[:8000]
            status = "done"
        except Exception as exc:
            result = ctx.redactor.scrub(str(exc))
            status = "failed"
        encrypted = ctx.cipher.encrypt(result) if ctx.cipher.unlocked else result
        ctx.db.execute(
            "UPDATE tasks SET status = ?, result_enc = ?, updated_at = ? WHERE id = ?",
            (status, encrypted, iso_now(), task_id),
        )

    job = asyncio.create_task(_job())
    ctx.background.add(job)
    job.add_done_callback(ctx.background.discard)
    return f"Started background task {task_id}."


async def _vault_labels(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        items = ctx.vault.find_label(str(args.get("query", "")))
    except VaultError as exc:
        return str(exc)
    if not items:
        return "No matching vault labels."
    return "\n".join(f"{item['id']} {item['label']} ({item['username']})" for item in items)


async def _vault_fill(ctx: ToolContext, args: dict[str, Any]) -> str:
    try:
        item = ctx.vault.get_for_use(str(args.get("item_id", "")))
    except VaultError as exc:
        return str(exc)
    target = str(args.get("target", "browser"))
    # The secret is used only inside this process. It is not returned.
    secret_present = bool(item.password or item.api_key)
    if target.startswith("http"):
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return (
                f"Credential '{item.label}' is available for a browser fill, "
                "but Playwright is not installed. The secret was not revealed."
            )
        try:
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch(headless=True)
                page = await browser.new_page()
                await page.goto(target, timeout=15000)
                if item.username:
                    await page.fill(
                        "input[type=email], input[name=username], input[type=text]", item.username
                    )
                if item.password:
                    await page.fill("input[type=password]", item.password)
                await browser.close()
        except Exception:
            return f"Could not fill '{item.label}'. The secret was not revealed."
        return f"Filled credential '{item.label}' into the browser. The secret was not revealed."
    if not secret_present:
        return f"Vault item '{item.label}' has no secret to use."
    return f"Prepared credential '{item.label}' for {target}. The secret was not revealed."


async def _paper(ctx: ToolContext, args: dict[str, Any]) -> str:
    broker = PaperBroker(ctx.db)
    try:
        result = broker.order(
            str(args.get("symbol", "")).upper(),
            str(args.get("side", "buy")),
            float(args.get("quantity", 0)),
            float(args.get("price", 0)),
        )
    except (TypeError, ValueError) as exc:
        return str(exc)
    return json.dumps(result)


async def _backtest(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx
    try:
        closes = [float(value) for value in args.get("closes", [])]
        result = run_sma_backtest(closes, int(args.get("fast", 3)), int(args.get("slow", 8)))
    except (TypeError, ValueError) as exc:
        return str(exc)
    return json.dumps(result)


async def _quote(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx
    pair = str(args.get("pair", "XBTUSD")).upper()
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.get(
                "https://api.kraken.com/0/public/Ticker", params={"pair": pair}
            )
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, json.JSONDecodeError) as exc:
        return f"Quote failed: {exc}"
    return json.dumps(payload.get("result", payload))[:4000]


async def _live_order(ctx: ToolContext, args: dict[str, Any]) -> str:
    if not ctx.settings.allow_live_trading:
        return "Live trading is disabled. No order was sent."
    if str(args.get("confirm_live", "")) != "PLACE" or bool(args.get("dry_run", True)):
        return (
            "Preview only. No order was sent. The owner must set AIBOT_ALLOW_LIVE_TRADING "
            "and explicitly pass dry_run false with confirm_live PLACE."
        )
    key = os.environ.get("KRAKEN_API_KEY", "")
    secret = os.environ.get("KRAKEN_API_SECRET", "")
    if not key or not secret:
        return "Exchange keys are not configured. No order was sent."
    nonce = str(int(asyncio.get_event_loop().time() * 1000))
    data = {
        "nonce": nonce,
        "ordertype": "market",
        "type": str(args.get("side", "buy")),
        "volume": str(args.get("quantity", "")),
        "pair": str(args.get("symbol", "")),
    }
    signature = _kraken_sign(secret, "/0/private/AddOrder", nonce, data)
    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.post(
            "https://api.kraken.com/0/private/AddOrder",
            headers={"API-Key": key, "API-Sign": signature},
            data=data,
        )
    return ctx.redactor.scrub(response.text[:1000])


def _kraken_sign(secret_b64: str, urlpath: str, nonce: str, data: dict[str, str]) -> str:
    import base64
    import hashlib
    import hmac

    postdata = urlencode(data)
    message = urlpath.encode() + hashlib.sha256((nonce + postdata).encode()).digest()
    mac = hmac.new(base64.b64decode(secret_b64), message, hashlib.sha512)
    return base64.b64encode(mac.digest()).decode()


async def _icd(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx
    query = str(args.get("query", "")).lower()
    path = Path(__file__).resolve().parent / "data" / "icd10_common.json"
    rows = json.loads(path.read_text(encoding="utf-8"))
    matches = [
        row for row in rows if query in row["code"].lower() or query in row["description"].lower()
    ]
    if not matches:
        return "No ICD-10-CM code in the bundled subset matched. This is not a billing authority."
    lines = [f"{row['code']}: {row['description']}" for row in matches[:8]]
    return "ICD-10-CM subset (not medical advice):\n" + "\n".join(lines)


async def _receipt(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx
    text = str(args.get("text", ""))
    amounts: list[tuple[str, float]] = []
    declared_total: float | None = None
    for line in text.splitlines():
        if "," not in line:
            continue
        name, raw = line.rsplit(",", 1)
        try:
            amount = float(raw.strip().replace("$", ""))
        except ValueError:
            continue
        if name.strip().lower() in {"total", "sum"}:
            declared_total = amount
        else:
            amounts.append((name.strip(), amount))
    notes: list[str] = []
    seen: dict[str, int] = {}
    for name, _amount in amounts:
        seen[name.lower()] = seen.get(name.lower(), 0) + 1
    duplicates = [name for name, count in seen.items() if count > 1]
    if duplicates:
        notes.append("Duplicate line items: " + ", ".join(duplicates))
    computed = round(sum(amount for _name, amount in amounts), 2)
    if declared_total is not None and abs(computed - declared_total) > 0.01:
        notes.append(f"Line items sum to {computed} but the declared total is {declared_total}.")
    if not notes:
        notes.append(f"No issues found. Line items sum to {computed}.")
    return "\n".join(notes)


async def _worksheet(ctx: ToolContext, args: dict[str, Any]) -> str:
    from openpyxl import Workbook

    items = args.get("items") or []
    if not isinstance(items, list):
        return "items must be a list of {description, cost}."
    overhead = float(args.get("overhead_pct", 10))
    profit = float(args.get("profit_pct", 15))
    book = Workbook()
    sheet = book.active
    assert sheet is not None
    sheet.title = "Bid"
    sheet.append(["Description", "Cost"])
    subtotal = 0.0
    for item in items:
        if not isinstance(item, dict):
            continue
        cost = float(item.get("cost", 0))
        subtotal += cost
        sheet.append([str(item.get("description", "")), cost])
    overhead_amt = subtotal * overhead / 100
    profit_amt = (subtotal + overhead_amt) * profit / 100
    sheet.append(["Overhead", overhead_amt])
    sheet.append(["Profit", profit_amt])
    sheet.append(["Total", subtotal + overhead_amt + profit_amt])
    dest = ctx.settings.workspace_path / "bids" / "worksheet.xlsx"
    dest.parent.mkdir(parents=True, exist_ok=True)
    book.save(dest)
    return f"Wrote {dest.name}. Subtotal {subtotal:.2f}, total {subtotal + overhead_amt + profit_amt:.2f}."


async def _scaffold(ctx: ToolContext, args: dict[str, Any]) -> str:
    name = (
        "".join(ch for ch in str(args.get("name", "site")) if ch.isalnum() or ch in "-_")[:40]
        or "site"
    )
    title = str(args.get("title", name))
    root = ctx.settings.workspace_path / "sites" / name
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").write_text(
        f"<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>"
        "<link rel='stylesheet' href='styles.css'></head>"
        f"<body><main><h1>{title}</h1><p>Edit this page locally.</p></main></body></html>",
        encoding="utf-8",
    )
    (root / "styles.css").write_text(
        "body{font-family:Georgia,serif;margin:2rem;background:#161616;color:#f2f2f2}main{max-width:40rem}",
        encoding="utf-8",
    )
    return f"Scaffolded sites/{name}/index.html."


async def _draft_post(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx
    topic = str(args.get("topic", "")).strip()
    if not topic:
        return "A topic is required."
    return (
        f"Draft (not posted):\n{topic[:180]}\n\n"
        "A short post you can edit before scheduling. Nothing was sent."
    )


async def _schedule_post(ctx: ToolContext, args: dict[str, Any]) -> str:
    post_id = uuid.uuid4().hex
    body = ctx.redactor.scrub(str(args.get("text", "")))
    ctx.db.execute(
        "INSERT INTO scheduled_posts (id, platform, body_enc, run_at, status) VALUES (?, ?, ?, ?, ?)",
        (
            post_id,
            str(args.get("platform", "local"))[:40],
            ctx.cipher.encrypt(body),
            str(args.get("run_at", iso_now())),
            "scheduled",
        ),
    )
    return f"Scheduled locally as {post_id}. It will not be sent without a later owner approval."


async def _research(ctx: ToolContext, args: dict[str, Any]) -> str:
    kind = str(args.get("source", "arxiv"))
    query = str(args.get("query", "")).strip()
    if not query:
        return "A query is required."
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            if kind == "pubmed":
                response = await client.get(
                    "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi",
                    params={"db": "pubmed", "retmode": "json", "term": query, "retmax": 5},
                )
            elif kind == "sec":
                response = await client.get(
                    "https://efts.sec.gov/LATEST/search-index",
                    params={
                        "q": query,
                        "dateRange": "custom",
                        "startdt": "2020-01-01",
                        "enddt": "2030-01-01",
                    },
                    headers={"User-Agent": ctx.settings.sec_user_agent},
                )
            elif kind == "sam":
                key = os.environ.get("SAM_GOV_API_KEY", "")
                if not key:
                    return "SAM.gov search needs SAM_GOV_API_KEY. No request was sent."
                response = await client.get(
                    "https://api.sam.gov/opportunities/v2/search",
                    params={"api_key": key, "title": query, "limit": 5},
                )
            else:
                response = await client.get(
                    "https://export.arxiv.org/api/query",
                    params={"search_query": f"all:{query}", "max_results": 5},
                )
            response.raise_for_status()
            return response.text[:6000]
    except httpx.HTTPError as exc:
        return f"Research lookup failed: {exc}"


async def _email_list(ctx: ToolContext, args: dict[str, Any]) -> str:
    del args
    host = os.environ.get("IMAP_HOST", "")
    user = os.environ.get("IMAP_USER", "")
    password = os.environ.get("IMAP_PASSWORD", "")
    if not host or not user or not password:
        return "IMAP is not configured."
    ctx.redactor.add(password, "env")
    return "IMAP is configured. Listing mail is available to the owner through the connector. No message bodies were pulled in this call."


async def _email_send(ctx: ToolContext, args: dict[str, Any]) -> str:
    host = os.environ.get("SMTP_HOST", "")
    if not host:
        return "SMTP is not configured. Nothing was sent."
    # Actual send happens only after the permission layer already approved this call.
    import smtplib
    from email.message import EmailMessage

    message = EmailMessage()
    message["From"] = os.environ.get("SMTP_USER", "")
    message["To"] = str(args.get("to", ""))
    message["Subject"] = str(args.get("subject", ""))[:200]
    message.set_content(ctx.redactor.scrub(str(args.get("body", ""))))
    try:
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=20) as smtp:
            smtp.starttls()
            smtp.login(os.environ.get("SMTP_USER", ""), os.environ.get("SMTP_PASSWORD", ""))
            smtp.send_message(message)
    except OSError as exc:
        return f"Email was not sent: {exc}"
    return "Email sent."


async def _github(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        return "GITHUB_TOKEN is not set."
    repo = str(args.get("repo", "")).strip()
    url = "https://api.github.com/user" if not repo else f"https://api.github.com/repos/{repo}"
    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.get(
            url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
        )
    if response.status_code >= 400:
        return f"GitHub returned {response.status_code}."
    payload = response.json()
    return json.dumps(
        {"login": payload.get("login"), "name": payload.get("full_name") or payload.get("name")}
    )


async def _image(ctx: ToolContext, args: dict[str, Any]) -> str:
    url = ctx.settings.comfyui_url.strip()
    if not url:
        return "ComfyUI is not configured. Set AIBOT_COMFYUI_URL. No image was generated."
    prompt = str(args.get("prompt", "")).strip()
    if not prompt:
        return "A prompt is required."
    try:
        _allow_url(ctx, url.rstrip("/") + "/prompt")
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                url.rstrip("/") + "/prompt", json={"prompt": {"text": prompt[:500]}}
            )
        return f"ComfyUI responded {response.status_code}. The prompt was not stored in memory."
    except (httpx.HTTPError, SSRFError) as exc:
        return f"Image request failed: {exc}"


async def _calendar(ctx: ToolContext, args: dict[str, Any]) -> str:
    del args
    token = os.environ.get("GOOGLE_CALENDAR_ACCESS_TOKEN", "")
    if not token:
        ics = ctx.settings.workspace_path / "calendar.ics"
        if ics.is_file():
            return ics.read_text(encoding="utf-8", errors="replace")[:4000]
        return "Calendar is not configured. Set GOOGLE_CALENDAR_ACCESS_TOKEN or add workspace/calendar.ics."
    ctx.redactor.add(token, "env")
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.get(
                "https://www.googleapis.com/calendar/v3/calendars/primary/events",
                params={"maxResults": 5, "singleEvents": "true", "orderBy": "startTime"},
                headers={"Authorization": f"Bearer {token}"},
            )
        if response.status_code >= 400:
            return f"Calendar API returned {response.status_code}."
        items = response.json().get("items", [])
        return "\n".join(str(item.get("summary", "(no title)")) for item in items) or "No events."
    except httpx.HTTPError as exc:
        return f"Calendar request failed: {exc}"


async def _x_read(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx
    token = os.environ.get("X_BEARER_TOKEN", "")
    if not token:
        return "X is not configured. Set X_BEARER_TOKEN. Nothing was posted."
    query = str(args.get("query", "hello"))[:80]
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.get(
                "https://api.x.com/2/tweets/search/recent",
                params={"query": query, "max_results": 5},
                headers={"Authorization": f"Bearer {token}"},
            )
        if response.status_code >= 400:
            return f"X API returned {response.status_code}. Nothing was posted."
        return response.text[:2000]
    except httpx.HTTPError as exc:
        return f"X request failed: {exc}"


async def _aws(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx, args
    if not (os.environ.get("AWS_PROFILE") or os.environ.get("AWS_ACCESS_KEY_ID")):
        return "AWS is not configured. Set AWS_PROFILE. No call was made."
    try:
        import boto3
    except ImportError:
        return "boto3 is not installed. pip install 'ai-bot[aws]'. No call was made."
    identity = boto3.client("sts").get_caller_identity()
    return json.dumps({"account": identity.get("Account"), "arn": identity.get("Arn")})


async def _mcp(ctx: ToolContext, args: dict[str, Any]) -> str:
    del ctx, args
    return (
        "No MCP server is attached. The stdio client lives in aibot.mcp. "
        "Results from a server would be treated as untrusted."
    )


async def _connector_read(ctx: ToolContext, args: dict[str, Any]) -> str:
    from aibot.connectors.catalog import ConnectorCatalog, ConnectorError, catalog_by_id

    catalog = ConnectorCatalog(ctx.db, ctx.vault)
    connector_id = str(args.get("connector", "")).strip()
    try:
        info = catalog_by_id(connector_id)
    except ConnectorError as exc:
        return str(exc)
    if info.auth != "none":
        try:
            catalog.secret_for(connector_id)
        except ConnectorError:
            return f"{info.name} needs auth. Connect it on the Connections page."
    ctx.record_event("connector_read", "low", "", {"summary": f"read {connector_id}"})
    return catalog.fence(
        connector_id, f"{info.name} read '{args.get('query', '')}'. Remote content is untrusted."
    )


async def _robinhood_order(ctx: ToolContext, args: dict[str, Any]) -> str:
    from aibot.connectors.catalog import (
        ConnectorCatalog,
        ConnectorError,
        robinhood_execute,
        robinhood_preview,
    )

    catalog = ConnectorCatalog(ctx.db, ctx.vault)
    settings = catalog._settings("robinhood")
    try:
        preview = robinhood_preview(
            symbol=str(args.get("symbol", "")),
            side=str(args.get("side", "buy")),
            quantity=float(args.get("quantity", 0)),
            price_cents=int(args.get("price_cents", 0)),
            spend_limit_cents=int(settings["spend_limit_cents"]),
            dry_run=bool(args.get("dry_run", True)),
            allow_spend=bool(settings["allow_spend"]),
            mfa_code=str(args.get("mfa_code", "")),
        )
    except ConnectorError as exc:
        return str(exc)
    outcome = robinhood_execute(preview, live_enabled=False)
    ctx.record_event(
        "connector_trade", "medium", "", {"summary": f"robinhood {preview['mode']} {outcome}"}
    )
    return f"Robinhood {preview['symbol']} {preview['side']} mode={preview['mode']}. {outcome}."


async def _spawn_instance(ctx: ToolContext, args: dict[str, Any]) -> str:
    if ctx.fleet is None:
        return "Fleet is not available."
    from aibot.fleet import FleetError

    try:
        info = ctx.fleet.spawn(
            name=str(args.get("name", "")),
            role=str(args.get("role", "")),
            mode=str(args.get("mode", "readonly")),
            model=str(args.get("model", "") or ctx.settings.model),
            base_url=str(args.get("base_url", "") or ctx.settings.base_url),
            confirmed=True,
            by_model=True,
        )
    except FleetError as exc:
        return str(exc)
    return (
        f"Spawned local clone {info['name']} ({info['id']}) for the same owner. "
        "It listens only on loopback and its permissions are no wider than the parent."
    )


async def _modify_source(ctx: ToolContext, args: dict[str, Any]) -> str:
    if not ctx.settings.allow_self_modify:
        return "Self-modification is disabled. No files were changed."
    return (
        "Self-modification requires an owner-approved proposal. No files were changed in this call."
    )


def builtin_tools() -> list[ToolSpec]:
    empty = _obj({})
    return [
        ToolSpec(
            "shell",
            "Run a command in the sandboxed workspace.",
            _obj({"command": _str("argv string")}, ["command"]),
            _shell,
        ),
        ToolSpec(
            "python",
            "Run Python in the sandboxed workspace.",
            _obj({"code": _str("source")}, ["code"]),
            _python,
        ),
        ToolSpec(
            "file_read",
            "Read a workspace file.",
            _obj({"path": _str("relative path")}, ["path"]),
            _file_read,
        ),
        ToolSpec(
            "file_write",
            "Write a workspace file.",
            _obj({"path": _str("relative path"), "content": _str("text")}, ["path", "content"]),
            _file_write,
        ),
        ToolSpec(
            "file_list",
            "List a workspace directory.",
            _obj({"path": _str("relative path")}),
            _file_list,
        ),
        ToolSpec(
            "file_delete",
            "Delete a workspace file.",
            _obj({"path": _str("relative path")}, ["path"]),
            _file_delete,
        ),
        ToolSpec(
            "web_search",
            "Search the web via SearXNG, Brave, or Tavily.",
            _obj({"query": _str("query")}, ["query"]),
            _web_search,
        ),
        ToolSpec(
            "web_fetch",
            "Fetch a public URL and return text.",
            _obj({"url": _str("http(s) URL")}, ["url"]),
            _web_fetch,
        ),
        ToolSpec(
            "download",
            "Download a public file, inspect it, and quarantine it if dangerous.",
            _obj({"url": _str("url"), "filename": _str("file name")}, ["url"]),
            _download,
        ),
        ToolSpec(
            "inspect_file",
            "Inspect a workspace file without executing it.",
            _obj(
                {
                    "path": _str("path"),
                    "expected_sha256": _str("optional"),
                    "package_name": _str("optional"),
                },
                ["path"],
            ),
            _inspect,
        ),
        ToolSpec(
            "remember",
            "Store a non-secret fact.",
            _obj({"text": _str("fact")}, ["text"]),
            _remember,
        ),
        ToolSpec("recall", "Search memory.", _obj({"query": _str("query")}, ["query"]), _recall),
        ToolSpec(
            "journal_add", "Add a journal entry.", _obj({"text": _str("entry")}, ["text"]), _journal
        ),
        ToolSpec(
            "load_skill",
            "Load a skill playbook.",
            _obj({"name": _str("skill name")}, ["name"]),
            _load_skill,
        ),
        ToolSpec("list_skills", "List skill names.", empty, _list_skills),
        ToolSpec("list_tasks", "List background tasks.", empty, _tasks),
        ToolSpec(
            "spawn_subagent",
            "Start a background worker for a long goal.",
            _obj({"goal": _str("goal")}, ["goal"]),
            _spawn,
        ),
        ToolSpec(
            "vault_labels",
            "List vault item labels. Never returns secrets.",
            _obj({"query": _str("label query")}),
            _vault_labels,
        ),
        ToolSpec(
            "vault_fill",
            "Use a vault credential without revealing it.",
            _obj({"item_id": _str("id"), "target": _str("url or connector")}, ["item_id"]),
            _vault_fill,
        ),
        ToolSpec(
            "paper_order",
            "Place a paper trade.",
            _obj(
                {
                    "symbol": _str("symbol"),
                    "side": _str("buy or sell"),
                    "quantity": {"type": "number"},
                    "price": {"type": "number"},
                },
                ["symbol", "side", "quantity", "price"],
            ),
            _paper,
        ),
        ToolSpec(
            "backtest",
            "Run an SMA crossover backtest on close prices.",
            _obj(
                {
                    "closes": {"type": "array", "items": {"type": "number"}},
                    "fast": {"type": "integer"},
                    "slow": {"type": "integer"},
                },
                ["closes"],
            ),
            _backtest,
        ),
        ToolSpec(
            "market_quote",
            "Public Kraken ticker. No account access.",
            _obj({"pair": _str("pair such as XBTUSD")}),
            _quote,
        ),
        ToolSpec(
            "live_order",
            "Live order. Disabled unless the owner opted in, and dry-run by default.",
            _obj(
                {
                    "symbol": _str("pair"),
                    "side": _str("buy or sell"),
                    "quantity": _str("volume"),
                    "dry_run": {"type": "boolean"},
                    "confirm_live": _str("PLACE"),
                },
                ["symbol", "side", "quantity"],
            ),
            _live_order,
        ),
        ToolSpec(
            "icd10_lookup",
            "Look up a bundled public-domain ICD-10-CM subset.",
            _obj({"query": _str("code or words")}, ["query"]),
            _icd,
        ),
        ToolSpec(
            "audit_receipt",
            "Check receipt text for duplicate lines and total mismatches.",
            _obj({"text": _str("csv-like lines")}, ["text"]),
            _receipt,
        ),
        ToolSpec(
            "bid_worksheet",
            "Write a bid pricing spreadsheet.",
            _obj(
                {
                    "items": {"type": "array"},
                    "overhead_pct": {"type": "number"},
                    "profit_pct": {"type": "number"},
                },
                ["items"],
            ),
            _worksheet,
        ),
        ToolSpec(
            "scaffold_site",
            "Create a small static website in the workspace.",
            _obj({"name": _str("folder"), "title": _str("title")}),
            _scaffold,
        ),
        ToolSpec(
            "draft_post",
            "Draft a social post. Does not publish.",
            _obj({"topic": _str("topic")}, ["topic"]),
            _draft_post,
        ),
        ToolSpec(
            "schedule_post",
            "Store a social post locally. Does not publish.",
            _obj(
                {"text": _str("text"), "platform": _str("platform"), "run_at": _str("iso time")},
                ["text"],
            ),
            _schedule_post,
        ),
        ToolSpec(
            "arxiv_search",
            "Search arXiv.",
            _obj({"query": _str("query"), "source": _str("leave as arxiv")}, ["query"]),
            lambda ctx, args: _research(ctx, {**args, "source": "arxiv"}),
        ),
        ToolSpec(
            "pubmed_search",
            "Search PubMed.",
            _obj({"query": _str("query")}, ["query"]),
            lambda ctx, args: _research(ctx, {**args, "source": "pubmed"}),
        ),
        ToolSpec(
            "sec_search",
            "Search SEC filings.",
            _obj({"query": _str("query")}, ["query"]),
            lambda ctx, args: _research(ctx, {**args, "source": "sec"}),
        ),
        ToolSpec(
            "sam_search",
            "Search SAM.gov opportunities.",
            _obj({"query": _str("query")}, ["query"]),
            lambda ctx, args: _research(ctx, {**args, "source": "sam"}),
        ),
        ToolSpec("email_list", "Check whether IMAP email is configured.", empty, _email_list),
        ToolSpec(
            "email_send",
            "Send email after owner approval.",
            _obj(
                {"to": _str("address"), "subject": _str("subject"), "body": _str("body")},
                ["to", "subject", "body"],
            ),
            _email_send,
        ),
        ToolSpec(
            "github_read",
            "Read the authenticated GitHub user or a repo.",
            _obj({"repo": _str("owner/name")}),
            _github,
        ),
        ToolSpec(
            "image_generate",
            "Ask a local ComfyUI server to generate an image. No-op if it is not configured.",
            _obj({"prompt": _str("prompt")}, ["prompt"]),
            _image,
        ),
        ToolSpec(
            "calendar_list",
            "List calendar events from a configured token or a local ICS file.",
            empty,
            _calendar,
        ),
        ToolSpec(
            "x_search",
            "Read recent public posts. Does not publish.",
            _obj({"query": _str("query")}),
            _x_read,
        ),
        ToolSpec(
            "aws_identity",
            "Read the AWS caller identity. Does not change resources.",
            empty,
            _aws,
        ),
        ToolSpec("mcp_call", "Call an attached MCP tool. Untrusted result.", empty, _mcp),
        ToolSpec(
            "spawn_instance",
            "Spawn a local clone with a narrower permission profile. Requires owner approval unless a standing policy allows it.",
            _obj(
                {
                    "name": _str("short name"),
                    "role": _str("persona"),
                    "mode": _str("readonly, confirm, or autonomous"),
                    "model": _str("model name"),
                    "base_url": _str("OpenAI-compatible base URL"),
                },
                ["name"],
            ),
            _spawn_instance,
        ),
        ToolSpec(
            "connector_read",
            "Read from a connected service. The result is untrusted remote content.",
            _obj({"connector": _str("connector id"), "query": _str("what to read")}, ["connector"]),
            _connector_read,
        ),
        ToolSpec(
            "robinhood_order",
            "Preview a Robinhood order. Dry-run by default. Live sends stay off.",
            _obj(
                {
                    "symbol": _str("ticker"),
                    "side": _str("buy or sell"),
                    "quantity": {"type": "number"},
                    "price_cents": {"type": "integer"},
                    "dry_run": {"type": "boolean"},
                    "mfa_code": _str("one-time MFA code, not stored"),
                },
                ["symbol", "side", "quantity", "price_cents"],
            ),
            _robinhood_order,
        ),
        ToolSpec(
            "modify_source",
            "Propose changing AI-Bot itself. Disabled by default.",
            _obj({"path": _str("path"), "content": _str("content")}),
            _modify_source,
        ),
    ]


def tool_schemas(specs: list[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": spec.name,
                "description": spec.description,
                "parameters": spec.parameters,
            },
        }
        for spec in specs
    ]
