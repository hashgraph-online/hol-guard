"""Read-only status compatibility for a daemon manager without the report op."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import cast

from ..extension_builder.errors import BuilderError
from ..extension_builder.io import read_bytes
from ..native_daemon_manage import (
    _guard_daemon_pid_is_running,  # pyright: ignore[reportPrivateUsage]
    _guard_daemon_pid_matches_command,  # pyright: ignore[reportPrivateUsage]
    load_authenticated_daemon_state,
    load_daemon_lifecycle_events,
)
from ..native_daemon_peer import load_guard_daemon_endpoint_url

_STATE_BYTES = 64 * 1024
_PID_MAX = (1 << (32 if os.name == "nt" else 31)) - 1


def _positive_integer(value: object, maximum: int) -> int | None:
    return value if type(value) is int and 0 < value <= maximum else None


def legacy_daemon_status(guard_home: Path, cli_version: str) -> dict[str, object]:
    # A compatibility peer can still answer the original native reader calls.
    # Do not echo arbitrary state values or open an unbounded state file.
    try:
        observed = cast(
            object,
            json.loads(
                read_bytes(guard_home / "daemon-state.json", limit=_STATE_BYTES, anchor=guard_home).decode("utf-8")
            ),
        )
    except (BuilderError, ValueError, OSError, RecursionError):
        observed = None
    state = cast(dict[str, object], observed) if isinstance(observed, dict) else {}
    pid = _positive_integer(state.get("pid"), _PID_MAX)
    port = _positive_integer(state.get("port"), 65535)
    running = (
        pid is not None
        and _guard_daemon_pid_is_running(pid)
        and _guard_daemon_pid_matches_command(pid, expected_guard_home=guard_home)
    )
    version = None
    url = None
    if running and port is not None:
        signed = load_authenticated_daemon_state(guard_home)
        if signed is not None:
            signed_home = signed.get("guard_home")
            try:
                same_home = isinstance(signed_home, str) and Path(signed_home).resolve() == guard_home.resolve()
            except (OSError, RuntimeError, ValueError):
                same_home = False
            if (
                same_home
                and _positive_integer(signed.get("pid"), _PID_MAX) == pid
                and _positive_integer(signed.get("port"), 65535) == port
            ):
                value = signed.get("package_version")
                version = value if isinstance(value, str) and value else None
                verified_url = load_guard_daemon_endpoint_url(guard_home)
                if verified_url == f"http://127.0.0.1:{port}":
                    url = verified_url
    report: dict[str, object] = {
        "running": running,
        "version": version or ("unknown" if running else cli_version),
        "cli_version": cli_version,
        "daemon_version": version,
    }
    if port is not None:
        report["port"] = port
    if pid is not None:
        report["pid"] = pid
    if url is not None:
        report["url"] = url
    events = load_daemon_lifecycle_events(guard_home, limit=1)
    if events:
        report["last_lifecycle_event"] = events[-1]
    return report
