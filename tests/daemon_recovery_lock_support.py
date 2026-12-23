"""Test holders for the actual native daemon recovery lock and its bounded recovery op."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from codex_plugin_scanner.guard.mdm.file_lock import release_file_lock
from codex_plugin_scanner.guard.native_daemon_manage import try_lock_daemon_file
from codex_plugin_scanner.guard.native_runtime import native_runtime_status

LOCK_TIMEOUT = "Timed out waiting for Guard daemon recovery ownership."


@contextmanager
def hold_recovery_lock(home: Path) -> Iterator[None]:
    """Hold the real cross-process lock file without a Python recovery implementation."""
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (home / "daemon-recovery.lock").open("a+b") as handle:
        assert try_lock_daemon_file(handle)
        try:
            yield
        finally:
            release_file_lock(handle)


def native_recovery_without_launch(home: Path, budget_ms: int) -> dict[str, object]:
    """Invoke the actual native recovery, deliberately without a launch command."""
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert "daemon-manage-v1" in status.capabilities.features
    answer = subprocess.run(
        [str(status.identity.path), "daemon-manage", "--stdin"],
        input=json.dumps(
            {
                "schema": "daemon-manage.v1",
                "op": "recover",
                "guard_home": str(home.resolve()),
                "implicit_home": str((home.parent / "not-default-guard").resolve()),
                "caller_pid": os.getpid(),
                "caller_parent_pid": os.getppid(),
                "budget_ms": budget_ms,
                "failure_kind": "transport-failure",
            }
        ),
        text=True,
        capture_output=True,
        timeout=10,
        check=True,
        cwd=home.parent,
    )
    return json.loads(answer.stdout)


def recovery_requested(home: Path) -> bool:
    for path in (home / "daemon-lifecycle").glob("*.json"):
        try:
            event = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(event, dict) and event.get("event") == "recovery_requested":
            return True
    return False
