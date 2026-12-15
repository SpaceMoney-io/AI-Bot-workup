# Contributing

AI-Bot is open source under the MIT license. Issues and pull requests are welcome.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

On Windows, activate with `.venv\Scripts\activate`.

Copy `.env.example` to `.env` only on your machine. Do not commit secrets, personal data, or proprietary code.

## Checks

```bash
ruff check src tests
ruff format --check src tests
mypy
pytest
```

GitHub Actions runs the same commands.

## Adding a tool

1. Add a `ToolSpec` in `src/aibot/toolbox.py`.
2. If the tool changes the machine, sends a message, spends money, or touches the vault, add its name to `PRIVILEGED_TOOLS` or `ALWAYS_CONFIRM` in `src/aibot/security/injection.py`.
3. If the tool returns web pages, email, or other outside text, add the name to `_UNTRUSTED_TOOLS` in `src/aibot/agent.py` so the result is fenced.
4. Cover the permission decision and one happy path with a test that does not call a live service.

## Adding a skill

Drop a markdown file in `skills/` or `src/aibot/bundled_skills/` with:

```markdown
---
name: my-skill
description: One sentence the model sees in the skill index.
---

Instructions for the model.
```

The owner loads it with the `load_skill` tool. Edits to bundled skills in a running install should go through an owner-confirmed proposal; do not instruct the model to rewrite its own program.

## Security changes

Read `SECURITY.md` first. Do not add telemetry, a silent updater, a default bind other than loopback, or a second user. Plugins must declare permissions and be hash-checked after the owner approves them.

## Code style

Python 3.11+, type hints on public functions, Ruff line length 100. Format with `ruff format`.
