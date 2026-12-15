# AI-Bot

AI-Bot is a local personal agent you can point at any OpenAI-compatible model, including ordinary weights and abliterated Llama, Qwen, Mistral, Gemma, and DeepSeek builds. One install has one owner. The model does not decide what the program is allowed to do.

The web UI, CLI, vault, memory, and audit log stay on the machine that runs them. This repository does not phone home, and the authors of the repo have no path into your install.

## Five-minute start

Requires Python 3.11+ and, for a local model, [Ollama](https://ollama.com).

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
cp .env.example .env        # optional
aibot setup --name "Your Name"
ollama pull llama3.2
aibot serve
```

Open <http://127.0.0.1:8080>, finish login, and send a message.

`aibot setup` asks for a passphrase of at least 12 characters. That passphrase is the only owner of this copy. A second enrollment is refused.

With [uv](https://docs.astral.sh/uv/):

```bash
uv venv && source .venv/bin/activate
uv pip install -e .
aibot setup --name "Your Name"
aibot serve
```

### Docker

The compose file publishes the UI on `127.0.0.1` only and turns on TLS with a certificate generated in a local volume (the browser will warn; that certificate never leaves the machine).

```bash
docker compose --profile bundle up --build
```

That starts the agent, Ollama, and SearXNG. Agent only:

```bash
docker compose up --build
```

Then open <https://127.0.0.1:8443>.

## What you get

- Chat UI with streaming replies, attachments, and voice hooks (whisper.cpp and Piper, when you point at the binaries), plus a CLI.
- Tools: sandboxed shell and Python, workspace files, web search (SearXNG by default, Brave or Tavily if you set a key), web fetch, optional Playwright, PDF/Office/spreadsheet read and write, image-generation hook for a local ComfyUI, speech hooks.
- Memory: profile, facts, journal, and local hash search over encrypted notes.
- Skills: markdown playbooks loaded on demand, including trading, SAM.gov bids, social drafts, a static site scaffold, SEC and paper search, receipt checks, ICD-10 lookup, and the download inspector.
- An MCP stdio client (Content-Length JSON-RPC) in `aibot.mcp`. Framing is tested; a server is not auto-started, and any result is treated as untrusted.
- Background tasks, cron routines, and signed webhooks.
- Connectors that stay quiet until you set environment variables: IMAP/SMTP, Google Calendar token, GitHub, X, Kraken/Coinbase (read by default; live orders need a second opt-in), AWS profile detection.
- A credential vault, a permission gate, a hash-chained audit log, and a security dashboard.
- A download inspector that never executes the sample. Dangerous files are encrypted into a quarantine folder.

## Architecture

```mermaid
flowchart LR
  owner[Owner browser or CLI] --> ui[Loopback UI]
  ui --> gate[Session, CSRF, bind check]
  gate --> agent[Agent loop]
  agent --> model[OpenAI-compatible model]
  agent --> policy[Permission layer]
  policy --> tools[Tools and connectors]
  tools --> sandbox[Workspace sandbox]
  agent --> memory[(Encrypted memory)]
  policy --> audit[(Hash-chained audit)]
  ui --> vault[(Vault)]
  tools --> inspector[Download inspector]
  inspector --> quarantine[(Quarantine)]
```

The model sees tool schemas and fenced untrusted text. It does not see vault secrets. A tool result that came from the web, email, or a file is marked untrusted, and privileged tools then wait for an approval card.

## Models

Any server that speaks `/v1/chat/completions` works: Ollama, llama.cpp, LM Studio, vLLM, text-generation-webui, KoboldCpp, OpenAI, xAI, and OpenRouter. Set `AIBOT_PROVIDER=anthropic` for Anthropic's Messages API.

If the server rejects native tools, the client retries without them and parses a JSON or ReAct tool call. `<think>` blocks are stripped first. Tool calls echoed from inside an `<untrusted-data>` fence are ignored.

`aibot presets` prints starting points. VRAM numbers are approximate for Q4_K_M:

| Preset | Size | Quant | VRAM | Notes |
| --- | --- | --- | --- | --- |
| llama3.2-3b | 3B | Q4_K_M | ~3 GB | Comfortable first model |
| llama3.1-8b-abliterated | 8B | Q4_K_M | ~6 GB | Example tag `huihui_ai/llama3.1-abliterated:8b` |
| qwen2.5-7b-abliterated | 7B | Q4_K_M | ~6 GB | Q5_K_M if you have ~8 GB |
| qwen2.5-14b-abliterated | 14B | Q4_K_M | ~10 GB | 12 GB card |
| qwen2.5-32b-abliterated | 32B | Q4_K_M | ~20 GB | 24 GB card |
| mistral-7b-abliterated | 7B | Q4_K_M | ~6 GB | Confirm the publisher tag |
| gemma2-9b-abliterated | 9B | Q4_K_M | ~7 GB | Q5_K_M prefers ~10 GB |
| deepseek-r1-distill-8b-abliterated | 8B | Q4_K_M | ~6 GB | Leave context for the trace |
| llama3.1-70b-abliterated | 70B | Q4_K_M | ~40 GB | Or Q3_K_M near 32 GB |

Tags move. Check the publisher before `ollama pull`. Q5_K_M is the usual quality step; Q8_0 is close to full weight and roughly doubles Q4 memory.

Apply a preset in the Model panel or:

```bash
# .env
AIBOT_BASE_URL=http://127.0.0.1:11434/v1
AIBOT_MODEL=llama3.2
AIBOT_CONTEXT_TOKENS=8192
AIBOT_NATIVE_TOOL_CALLING=auto
```

`auto` sends tools, and falls back to the text parser if the server returns HTTP 400. `off` always uses the parser. Context fitting summarizes older turns locally when the transcript exceeds the budget.

## Permissions

Default mode is `confirm`. The owner approves shell, Python, file writes and deletes, sending mail or chat, spending, live trades, vault use, and anything that edits the agent. `readonly` blocks those tools. `autonomous` allows non-sensitive tools, but untrusted content still forces an approval for privileged tools, and live trades and outbound messages always ask.

```bash
AIBOT_PERMISSION_MODE=confirm
AIBOT_TOOL_ALLOW=
AIBOT_TOOL_DENY=
AIBOT_ALLOW_LIVE_TRADING=0
AIBOT_ALLOW_SELF_MODIFY=0
```

Approvals show up as cards in the chat and on the Approvals panel. Nothing in a web page, PDF, or email can approve them.

## Vault

The vault is a separate AES-256-GCM file. The key is wrapped with Argon2id using a passphrase (the owner passphrase on first run). Idle time locks it. Secrets are registered with the redactor so they are removed from logs, memory, tool output, and the audit log.

The UI lists labels and masks passwords. Generate, export, and import are there; export is encrypted with a passphrase you choose. Create, delete, import, and export need the confirmation checkbox (`X-Owner-Confirm: yes` on the API).

```bash
aibot vault generate
aibot vault list
```

The model has `vault_labels` and `vault_fill`. Fill can type into a browser only when Playwright is installed and the owner has approved the call. The secret is not returned to the model.

## Security page and inspector

The Security panel shows posture (loopback bind, owner auth, vault lock, sandbox, telemetry off, signed updates, audit chain), charts, a timeline, and drill-down into the hash chain. Export is `GET /api/security/report`.

The Inspector panel accepts a drop or a path. It records SHA-256, optional publisher checksum, signature tools when they exist, ClamAV when it exists, bundled YARA-subset rules, magic bytes versus the extension, zip-bomb limits, and static heuristics. VirusTotal is hash-only unless you explicitly consent to an upload. Dangerous results are quarantined and not executed.

`aibot inspect ./some-file` does the same from the terminal.

Details and the threat model are in [SECURITY.md](SECURITY.md).

## Configuration

Environment variables override `aibot.yaml`. See `.env.example` and `examples/aibot.yaml`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AIBOT_HOST` | `127.0.0.1` | Bind address. Non-loopback needs expose and TLS. |
| `AIBOT_PORT` | `8080` | Port |
| `AIBOT_EXPOSE` | `0` | Opt in to a non-loopback bind |
| `AIBOT_TLS_CERT` / `AIBOT_TLS_KEY` | empty | Required when exposed |
| `AIBOT_ALLOWED_HOSTS` | `127.0.0.1,localhost,::1` | Host header allowlist |
| `AIBOT_PROXY_ORIGIN_SECRET` | empty | Reverse proxy must send `X-AIBot-Proxy-Secret` |
| `AIBOT_TRUSTED_PROXY_CIDRS` | empty | Peers allowed to send `X-Forwarded-For` |
| `AIBOT_TRUSTED_PROXY_HOPS` | `1` | Trusted hops counted from the right |
| `AIBOT_PROVIDER` | `openai_compat` | `openai_compat` or `anthropic` |
| `AIBOT_BASE_URL` | `http://127.0.0.1:11434/v1` | Model server |
| `AIBOT_MODEL` | `llama3.2` | Model name |
| `AIBOT_PERMISSION_MODE` | `confirm` | `confirm`, `autonomous`, `readonly` |
| `AIBOT_SANDBOX` | `restricted` | Workspace sandbox |
| `AIBOT_SEARXNG_URL` | `http://127.0.0.1:8088` | Search |
| `AIBOT_IDLE_LOCK_MINUTES` | `15` | Vault and session idle lock |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `XAI_API_KEY`, `OPENROUTER_API_KEY` | empty | Only if you use that host |
| `BRAVE_API_KEY`, `TAVILY_API_KEY` | empty | Optional search |
| `VIRUSTOTAL_API_KEY` | empty | Hash lookup |
| `SAM_GOV_API_KEY` | empty | Opportunity search |
| `IMAP_*`, `SMTP_*`, `GITHUB_TOKEN`, `X_BEARER_TOKEN` | empty | Connectors |
| `KRAKEN_API_KEY`, `KRAKEN_API_SECRET` | empty | Live trading, still gated |
| `AIBOT_WHISPER_BIN`, `AIBOT_PIPER_BIN`, `AIBOT_PIPER_MODEL` | empty | Voice |
| `AIBOT_COMFYUI_URL` | empty | Local image generation hook |
| `AIBOT_WEBHOOK_SECRET` | empty | HMAC for routine webhooks |

`aibot doctor` prints bind, enrollment, and audit-chain status without calling the network. `aibot audit` verifies the hash chain. `aibot update-verify manifest.json manifest.sig owner.pub` checks a bundle you already downloaded. It does not apply it.

## Teams

`aibot fleet spawn`, `list`, `stop`, and `delete` manage local clones. The Team panel does the same thing and can send a task to one clone and show that clone's chat.

Every clone is locked to the owner who enrolled the original install. A clone cannot enroll anyone else. Clones listen on `127.0.0.1` only. Messages between bots are signed and rejected from any other address. A clone's permission mode, tool allow list, live-trading flag, and spawn right can only be narrower than its parent. The vault is not copied. A clone can use one secret only after the owner grants that item. Spawns, messages, denials, and grants are written to the hash-chained audit log and show on the Security page.

`AIBOT_MAX_CLONES` (default 4) and `AIBOT_MAX_CLONE_DEPTH` (default 2) stop a bot from replicating without limit. Spawning asks the owner unless `AIBOT_FLEET_AUTO_APPROVE=1` is set as a standing policy. That policy still cannot widen permissions or pass the cap.

## Connections

The Connections page lists every built-in connector: Robinhood, Coinbase, Gmail, Google Calendar, Google Drive, GitHub, X, Slack, Discord, Telegram, Stripe, HubSpot, Plaid, AWS, web fetch, MCP, and Kraken. Status is connected, needs auth, or error. Account labels, scopes, last use, and read/write/spend toggles are there. Tokens are saved in the vault when you connect. They are not written to the repo or to `aibot.yaml`.

OAuth redirect URLs must stay on localhost. MCP works over stdio (Content-Length frames) and HTTP/SSE. Tool results from those servers are fenced as untrusted. Robinhood uses the optional `robin_stocks` extra when you install it. Orders are dry-run unless you turn on spend for that connector, set a limit in cents, and approve the action. A one-time MFA code is accepted for a login and is not stored.

The Security page includes a vault manager. Reveal, edit, and rotate ask for the passphrase again, and the revealed value is meant to be cleared after 30 seconds. The audit log records that a change happened, not the secret.

## Channels

Telegram, Discord, and Slack pollers run only when the bot token is set **and** the owner's account id was saved at enrollment. Messages from any other account are ignored and written to the security log. Email as a command source uses the enrolled address the same way. Message bodies are untrusted data even when the sender is the owner.

## Skills and tools

Bundled skills live in `src/aibot/bundled_skills/`. Your own skills can live in `skills/` or the workspace `skills/` directory.

Ask the model to `load_skill` with the skill name, or open the Skills panel. To add a tool, see [CONTRIBUTING.md](CONTRIBUTING.md).

MCP framing helpers are `encode_message` and `decode_frames` in `aibot.mcp`. Wire a subprocess yourself; do not trust its output.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
mypy
pytest
```

## License

MIT. See [LICENSE](LICENSE).
