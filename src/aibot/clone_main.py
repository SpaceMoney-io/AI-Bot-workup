"""Entry point for a clone process. The listen address is forced to loopback."""

from __future__ import annotations

from aibot.app import serve
from aibot.config import load_settings
from aibot.fleet import FleetError, assert_clone_bind


def main() -> None:
    settings = load_settings()
    settings = settings.model_copy(update={"clone": True, "host": "127.0.0.1", "expose": False})
    try:
        assert_clone_bind(settings.host)
    except FleetError as exc:
        raise SystemExit(str(exc)) from exc
    serve(settings)


if __name__ == "__main__":
    main()
