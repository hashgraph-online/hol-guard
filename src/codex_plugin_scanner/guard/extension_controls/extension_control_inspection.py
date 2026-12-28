"""Validated extension-control inspection, with an internal terminal reply option."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ..runtime import command_inspection
from ..runtime.command_extensions import CommandSafetyExtensionRegistry
from ..runtime.command_inspection_terminal_wire import VERSION, TerminalInspection
from ..runtime.extension_control_runtime import ExtensionControlRuntimeSnapshot
from .extension_control_errors import ExtensionControlApiError
from .extension_control_test_api import matching_controls


def inspect_command(
    payload: dict[str, object],
    *,
    guard_home: Path,
    read: Callable[[], tuple[CommandSafetyExtensionRegistry, ExtensionControlRuntimeSnapshot]],
    terminal_offer: str | None = None,
) -> dict[str, object] | TerminalInspection:
    raw_command = payload.get("command")
    command = raw_command.strip() if isinstance(raw_command, str) else ""
    if not command or command_inspection.exceeds_inspection_limit(command) or "\x00" in command:
        raise ExtensionControlApiError(400, "invalid_inspection_command")
    paths: dict[str, Path] = {}
    for field in ("cwd", "home_dir"):
        raw_path = payload.get(field)
        if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
            raise ExtensionControlApiError(400, f"invalid_{field}")
        path = Path(raw_path)
        if not path.is_absolute():
            raise ExtensionControlApiError(400, f"invalid_{field}")
        paths[field] = path
    registry, snapshot = matching_controls(read)
    try:
        if terminal_offer == VERSION:
            return command_inspection.inspect_command_terminal(
                command,
                offer=terminal_offer,
                cwd=paths["cwd"],
                home_dir=paths["home_dir"],
                guard_home=guard_home,
                extension_control_snapshot=snapshot,
                registry=registry,
            )
        return command_inspection.inspect_command(
            command,
            cwd=paths["cwd"],
            home_dir=paths["home_dir"],
            guard_home=guard_home,
            extension_control_snapshot=snapshot,
            registry=registry,
        )
    except ValueError as exc:
        raise ExtensionControlApiError(400, "invalid_inspection_command") from exc
