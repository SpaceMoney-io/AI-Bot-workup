"""Command line for setup, chat, vault, inspection, and the local server."""

from __future__ import annotations

import asyncio
import getpass
import json
from pathlib import Path

import typer

from aibot import __version__
from aibot.app import serve
from aibot.config import load_settings
from aibot.crypto import AesGcmCipher, load_or_create_key
from aibot.fleet import FleetError
from aibot.inspector.engine import Inspector
from aibot.llm.presets import PRESETS
from aibot.owner import OwnerError
from aibot.redaction import Redactor
from aibot.runtime import Runtime
from aibot.security.bind import UnsafeBindError, assert_bind_allowed
from aibot.security.updates import UpdateError, verify_manifest
from aibot.vault import VaultError, generate_password

main = typer.Typer(no_args_is_help=True, help="Local-first personal AI agent.")
vault_app = typer.Typer(no_args_is_help=True, help="Encrypted credential vault.")
fleet_app = typer.Typer(no_args_is_help=True, help="Local clones owned by the same person.")
main.add_typer(vault_app, name="vault")
main.add_typer(fleet_app, name="fleet")


def _passphrase(value: str | None) -> str:
    if value:
        return value
    return getpass.getpass("Passphrase: ")


@main.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@main.command("presets")
def presets() -> None:
    """List model presets, including abliterated examples."""
    for preset in PRESETS:
        kind = "abliterated" if preset["abliterated"] else "standard"
        typer.echo(
            f"{preset['id']:34} {preset['parameters']:4} {preset['quant']:8} ~{preset['vram_gb']} GB  {kind}"
        )


@main.command()
def doctor() -> None:
    """Check the local install. This command does not contact the network."""
    settings = load_settings()
    try:
        assert_bind_allowed(settings.host, settings.expose, settings.tls_cert, settings.tls_key)
        bind = "ok"
    except UnsafeBindError as exc:
        bind = str(exc)
    runtime = Runtime(settings)
    try:
        enrolled = bool(runtime.owner.status().get("enrolled"))
        chain = runtime.audit.verify()
    finally:
        runtime.close()
    typer.echo(f"version: {__version__}")
    typer.echo(f"bind: {settings.host}:{settings.port} ({bind})")
    typer.echo(f"owner enrolled: {enrolled}")
    typer.echo(f"audit chain ok: {chain['ok']} ({chain['records']} records)")
    typer.echo(f"permission mode: {settings.permission_mode}")
    typer.echo(f"sandbox: {settings.sandbox}")
    typer.echo("telemetry: off")
    redactor = Redactor()
    typer.echo(redactor.scrub(f"model: {settings.provider} {settings.model} @ {settings.base_url}"))


@main.command()
def setup(
    name: str = typer.Option("Owner", prompt=True),
    passphrase: str | None = typer.Option(
        None, help="Prefer the prompt. The shell may record this flag."
    ),
    totp: bool = typer.Option(False, help="Enable a TOTP second factor."),
) -> None:
    """Enroll the single owner of this install."""
    settings = load_settings()
    runtime = Runtime(settings)
    secret = _passphrase(passphrase)
    try:
        result = runtime.owner.enroll(display_name=name, passphrase=secret, enable_totp=totp)
        if not runtime.vault.exists():
            runtime.vault.initialize(secret)
    except (OwnerError, VaultError) as exc:
        typer.echo(str(exc))
        raise typer.Exit(code=1) from exc
    finally:
        runtime.close()
    typer.echo(f"Enrolled {result['display_name']}.")
    if result.get("totp_secret"):
        typer.echo("TOTP secret (store it now, it is not shown again):")
        typer.echo(result["totp_secret"])


@main.command("serve")
def serve_command(
    host: str | None = typer.Option(None, help="Defaults to 127.0.0.1"),
    port: int | None = typer.Option(None),
) -> None:
    """Start the local web UI."""
    overrides: dict[str, object] = {}
    if host:
        overrides["host"] = host
    if port:
        overrides["port"] = port
    settings = load_settings(**overrides)
    serve(settings)


@main.command()
def chat(message: str, passphrase: str | None = typer.Option(None)) -> None:
    """Send one message to the local model."""
    settings = load_settings()
    runtime = Runtime(settings)
    secret = _passphrase(passphrase)
    try:
        runtime.owner.login(secret, "")
        if runtime.vault.exists():
            runtime.vault.unlock(secret)
    except (OwnerError, VaultError) as exc:
        typer.echo("Authentication failed.")
        raise typer.Exit(code=1) from exc

    async def _run() -> None:
        async for event in runtime.agent.run(
            runtime.memory.new_conversation(message[:40]), message
        ):
            if event.get("type") == "token":
                typer.echo(event.get("text", ""), nl=False)
            elif event.get("type") == "approval":
                typer.echo(
                    f"\nApproval required for {event.get('tool')}. Open the web UI to approve it."
                )
        typer.echo()

    try:
        asyncio.run(_run())
    finally:
        runtime.close()


@main.command("inspect")
def inspect_cmd(
    path: Path,
    expected_sha256: str = typer.Option("", help="Publisher SHA-256, if you have one."),
) -> None:
    """Inspect a file without executing it."""
    settings = load_settings()
    cipher = AesGcmCipher(load_or_create_key(settings.data_path / "audit.key"))
    inspector = Inspector(settings.data_path / "quarantine", cipher, Redactor())
    report = inspector.inspect_path(path, expected_sha256=expected_sha256 or None)
    typer.echo(
        json.dumps(
            {key: report[key] for key in ("verdict", "sha256", "quarantined", "findings")}, indent=2
        )
    )


@main.command("audit")
def audit_cmd() -> None:
    """Verify the hash-chained audit log."""
    settings = load_settings()
    runtime = Runtime(settings)
    try:
        typer.echo(json.dumps(runtime.audit.verify()))
    finally:
        runtime.close()


@main.command("update-verify")
def update_verify(manifest: Path, signature: Path, public_key: Path) -> None:
    """Verify a signed update manifest. This does not download or apply anything."""
    try:
        result = verify_manifest(manifest, signature, public_key)
    except (UpdateError, OSError) as exc:
        typer.echo(str(exc))
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(result))
    if not result["ok"]:
        raise typer.Exit(code=1)


@vault_app.command("generate")
def vault_generate(length: int = 20) -> None:
    """Generate a password. It is printed once and not stored."""
    typer.echo(generate_password(length))


@vault_app.command("list")
def vault_list(passphrase: str | None = typer.Option(None)) -> None:
    """List vault labels. Secrets stay masked."""
    settings = load_settings()
    runtime = Runtime(settings)
    try:
        runtime.vault.unlock(_passphrase(passphrase))
        for item in runtime.vault.list_meta():
            typer.echo(
                f"{item['id']}  {item['label']}  user={item['username'] or '-'}  password={'yes' if item['has_password'] else 'no'}"
            )
    except VaultError as exc:
        typer.echo(str(exc))
        raise typer.Exit(code=1) from exc
    finally:
        runtime.vault.lock()
        runtime.close()


def _fleet_runtime(passphrase: str | None) -> Runtime:
    runtime = Runtime(load_settings())
    try:
        runtime.owner.login(_passphrase(passphrase), "")
    except OwnerError as exc:
        runtime.close()
        raise typer.Exit(code=1) from exc
    return runtime


@fleet_app.command("list")
def fleet_list(passphrase: str | None = typer.Option(None)) -> None:
    """List the coordinator and its local clones."""
    runtime = _fleet_runtime(passphrase)
    try:
        for item in runtime.fleet.list_instances():
            typer.echo(f"{item['status']:8} {item['name']:16} {item['id']}")
    finally:
        runtime.close()


@fleet_app.command("spawn")
def fleet_spawn(
    name: str,
    role: str = typer.Option("", help="Persona for this clone."),
    mode: str = typer.Option(
        "readonly", help="readonly, confirm, or autonomous. Cannot exceed the parent."
    ),
    passphrase: str | None = typer.Option(None),
) -> None:
    """Spawn a loopback clone enrolled to the same owner."""
    runtime = _fleet_runtime(passphrase)
    try:
        info = runtime.fleet.spawn(name=name, role=role, mode=mode, confirmed=True)
    except FleetError as exc:
        typer.echo(str(exc))
        raise typer.Exit(code=1) from exc
    finally:
        runtime.close()
    typer.echo(f"Spawned {info['name']} {info['id']} on 127.0.0.1")


@fleet_app.command("stop")
def fleet_stop(instance_id: str, passphrase: str | None = typer.Option(None)) -> None:
    """Stop a local clone."""
    runtime = _fleet_runtime(passphrase)
    try:
        runtime.fleet.stop(instance_id)
    except FleetError as exc:
        typer.echo(str(exc))
        raise typer.Exit(code=1) from exc
    finally:
        runtime.close()
    typer.echo("stopped")


@fleet_app.command("delete")
def fleet_delete(instance_id: str, passphrase: str | None = typer.Option(None)) -> None:
    """Delete a local clone and its private workspace."""
    runtime = _fleet_runtime(passphrase)
    try:
        runtime.fleet.delete(instance_id, confirmed=True)
    except FleetError as exc:
        typer.echo(str(exc))
        raise typer.Exit(code=1) from exc
    finally:
        runtime.close()
    typer.echo("deleted")


if __name__ == "__main__":
    main()
