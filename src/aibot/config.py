"""Runtime configuration. Environment and an optional YAML file. No secret logging."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict

from aibot.redaction import Redactor, redact_patterns
from aibot.util import parse_csv


class Settings(BaseSettings):
    """Owner-controlled settings. Defaults bind the web UI to loopback."""

    model_config = SettingsConfigDict(env_prefix="AIBOT_", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 8080
    expose: bool = False
    tls_cert: str = ""
    tls_key: str = ""
    allowed_hosts: str = "127.0.0.1,localhost,::1"
    allowed_origins: str = ""
    proxy_origin_secret: str = ""
    trusted_proxy_cidrs: str = ""
    trusted_proxy_hops: int = 1
    data_dir: str = "./data"
    workspace: str = "./workspace"
    session_ttl_hours: int = 12
    idle_lock_minutes: int = 15
    argon_memory_kib: int = 65536
    argon_time_cost: int = 2
    provider: str = "openai_compat"
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "llama3.2"
    api_key: str = ""
    context_tokens: int = 8192
    reserve_tokens: int = 768
    native_tool_calling: str = "auto"
    tool_call_format: str = "auto"
    temperature: float = 0.2
    max_steps: int = 8
    searxng_url: str = "http://127.0.0.1:8088"
    search_provider: str = "searxng"
    permission_mode: str = "confirm"
    tool_allow: str = ""
    tool_deny: str = ""
    allow_live_trading: bool = False
    allow_self_modify: bool = False
    sandbox: str = "restricted"
    shell_timeout: int = 30
    python_timeout: int = 30
    rate_limit_per_minute: int = 120
    auth_max_failures: int = 5
    auth_lockout_minutes: int = 15
    max_body_bytes: int = 2_000_000
    scheduler_enabled: bool = True
    testing: bool = False
    vault_use_keychain: bool = False
    block_anonymizers: bool = True
    sec_user_agent: str = "AI-Bot/0.1 (local research; contact: local-owner)"
    whisper_bin: str = ""
    piper_bin: str = ""
    piper_model: str = ""
    comfyui_url: str = ""
    clamscan_bin: str = ""
    yara_bin: str = ""
    config_file: str = "aibot.yaml"
    stream_responses: bool = True
    webhook_max_skew_seconds: int = 300
    clone: bool = False
    instance_id: str = ""
    max_clones: int = 4
    max_clone_depth: int = 2
    fleet_auto_approve: bool = False

    @property
    def data_path(self) -> Path:
        path = Path(self.data_dir).expanduser().resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def workspace_path(self) -> Path:
        path = Path(self.workspace).expanduser().resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def db_file(self) -> Path:
        return self.data_path / "aibot.db"

    def host_allowlist(self) -> set[str]:
        hosts = {item.lower() for item in parse_csv(self.allowed_hosts)}
        if self.testing:
            hosts.add("testserver")
        return hosts

    def origin_allowlist(self) -> set[str]:
        if self.allowed_origins.strip():
            return {item.rstrip("/") for item in parse_csv(self.allowed_origins)}
        port = self.port
        origins = {
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
            f"https://127.0.0.1:{port}",
            f"https://localhost:{port}",
        }
        if self.testing:
            origins.add("http://testserver")
        return origins

    def proxy_networks(self) -> list[str]:
        return parse_csv(self.trusted_proxy_cidrs)

    def allow_tools(self) -> set[str]:
        return set(parse_csv(self.tool_allow))

    def deny_tools(self) -> set[str]:
        return set(parse_csv(self.tool_deny))

    def redacted(self) -> dict[str, Any]:
        data = self.model_dump()
        redactor = Redactor()
        sensitive = {
            key
            for key in data
            if any(word in key for word in ("key", "secret", "password", "token"))
        }
        for key in sensitive:
            value = data[key]
            if isinstance(value, str):
                redactor.add(value)
        known = redactor.secrets()
        for key in list(data):
            if key in sensitive:
                data[key] = "" if not data[key] else "***"
            elif isinstance(data[key], str):
                value = data[key]
                data[key] = redact_patterns(value, replacement="***", known=known)
        return data


def load_settings(**overrides: Any) -> Settings:
    """Load YAML, then let environment variables and explicit overrides win."""
    if not overrides.get("testing"):
        load_dotenv(override=False)
    settings = Settings(**overrides)
    path = Path(os.environ.get("AIBOT_CONFIG", settings.config_file))
    if not path.is_file():
        return settings
    loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(loaded, dict):
        return settings
    updates: dict[str, Any] = {}
    for key, value in loaded.items():
        env_name = f"AIBOT_{str(key).upper()}"
        if env_name in os.environ or key in overrides:
            continue
        updates[str(key)] = value
    if not updates:
        return settings
    return settings.model_copy(update=updates)


def provider_api_key(settings: Settings) -> str:
    """Resolve a provider key from the environment. The value is never logged here."""
    if settings.api_key:
        return settings.api_key
    base = settings.base_url.lower()
    provider = settings.provider.lower()
    order: list[str] = []
    if provider == "anthropic":
        order.append("ANTHROPIC_API_KEY")
    if "openrouter.ai" in base:
        order.append("OPENROUTER_API_KEY")
    if "api.x.ai" in base or provider == "xai":
        order.append("XAI_API_KEY")
    order.extend(["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "XAI_API_KEY", "OPENROUTER_API_KEY"])
    seen: set[str] = set()
    for name in order:
        if name in seen:
            continue
        seen.add(name)
        value = os.environ.get(name, "")
        if value:
            return value
    return ""
