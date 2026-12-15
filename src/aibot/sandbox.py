"""Restricted shell and Python execution. The file is never granted a shell by the inspector."""

from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path

DENIED_FRAGMENTS = (
    "rm -rf /",
    "mkfs",
    "dd if=",
    ":(){",
    "chmod -R 777 /",
    "shutdown",
    "reboot",
    "> /dev/sd",
)

SAFE_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR", "SYSTEMROOT", "COMSPEC")


class SandboxError(Exception):
    pass


def resolve_in_root(root: Path, user_path: str) -> Path:
    """Resolve a path and reject escapes from the workspace root."""
    root_resolved = root.resolve()
    candidate = Path(user_path)
    if not candidate.is_absolute():
        candidate = root_resolved / candidate
    resolved = candidate.resolve()
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise SandboxError("path is outside the workspace")
    blocked_names = {".env", "vault.enc", "aibot.db", "audit.key"}
    if resolved.name in blocked_names or "quarantine" in resolved.parts:
        raise SandboxError("path is not available to the sandbox")
    return resolved


def _env() -> dict[str, str]:
    cleaned = {key: os.environ[key] for key in SAFE_ENV if key in os.environ}
    cleaned.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    return cleaned


def _denied(command: str) -> str | None:
    lowered = " ".join(command.lower().split())
    for fragment in DENIED_FRAGMENTS:
        if fragment in lowered:
            return fragment
    return None


def run_shell(command: str, workspace: Path, timeout: int) -> str:
    if not command.strip():
        raise SandboxError("empty command")
    hit = _denied(command)
    if hit is not None:
        raise SandboxError(f"command blocked by sandbox policy ({hit})")
    workspace.mkdir(parents=True, exist_ok=True)
    try:
        completed = subprocess.run(
            shlex.split(command),
            cwd=workspace,
            env=_env(),
            capture_output=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"command timed out after {timeout}s") from exc
    except FileNotFoundError as exc:
        raise SandboxError(str(exc)) from exc
    output = (completed.stdout + b"\n" + completed.stderr).decode("utf-8", errors="replace")
    if len(output) > 20000:
        output = output[:20000] + "\n[truncated]"
    return f"exit={completed.returncode}\n{output}"


def run_python(code: str, workspace: Path, timeout: int) -> str:
    if len(code) > 100_000:
        raise SandboxError("python source is too large")
    workspace.mkdir(parents=True, exist_ok=True)
    script = workspace / ".aibot-python-scratch.py"
    script.write_text(code, encoding="utf-8")
    try:
        completed = subprocess.run(
            [os.environ.get("PYTHON", "python3"), "-I", str(script)],
            cwd=workspace,
            env=_env(),
            capture_output=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"python timed out after {timeout}s") from exc
    finally:
        script.unlink(missing_ok=True)
    output = (completed.stdout + b"\n" + completed.stderr).decode("utf-8", errors="replace")
    if len(output) > 20000:
        output = output[:20000] + "\n[truncated]"
    return f"exit={completed.returncode}\n{output}"
