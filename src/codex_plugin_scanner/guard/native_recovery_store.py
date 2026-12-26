"""Thin adapter over the native recovery store (`daemon-recovery --stdin`, mode `store`).

The native runtime owns the `hol-guard-recovery.v1` contract, the recovery
state and receipt files, and the diagnostics archive. This module selects that
runtime and reads status or diagnostics through its installed CLI contract.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Final, cast

_STORE_FEATURE: Final = "daemon-recovery-store-v1"
_SESSION_SCHEMA: Final = "daemon-recovery.v1"


class RecoveryContractError(ValueError):
    """Raised when a public recovery payload violates the frozen protocol."""


class RecoveryDiagnosticsError(ValueError):
    """Raised when a local diagnostics payload is not contract-safe."""


def recovery_runtime_path(feature: str = _STORE_FEATURE) -> str:
    from .native_runtime import native_runtime_status

    status = native_runtime_status(deadline_monotonic=time.monotonic() + 10.0)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or feature not in status.capabilities.features
    ):
        raise RuntimeError("Guard daemon recovery needs the native runtime.")
    return str(status.identity.path)


def _run_native_store_line(line: str) -> subprocess.CompletedProcess[str]:
    """Send one JSONL frame to the fixed recovery command on the verified runtime."""

    if "\n" in line or "\r" in line:
        raise RecoveryContractError("recovery_store_frame_invalid")
    return subprocess.run(
        [recovery_runtime_path(), "daemon-recovery", "--stdin"],
        input=line + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30.0,
        check=False,
    )


def _native_store_call(guard_home: Path | None, request: dict[str, object]) -> object:
    line = json.dumps(
        {
            "schema": _SESSION_SCHEMA,
            "mode": "store",
            "guard_home": str(guard_home) if guard_home is not None else "",
            "store": request,
        }
    )
    completed = _run_native_store_line(line)
    try:
        reply = cast(object, json.loads(completed.stdout))
    except json.JSONDecodeError as error:
        raise RuntimeError("Guard daemon recovery runtime sent an invalid reply.") from error
    if not isinstance(reply, dict):
        raise RuntimeError("Guard daemon recovery runtime sent an invalid reply.")
    reply = cast(dict[str, object], reply)
    if "done" in reply:
        return reply["done"]
    code = str(reply.get("error", "recovery_store_failed"))
    kind = reply.get("kind")
    if kind == "missing":
        raise KeyError(code)
    if kind == "storage":
        raise OSError(code)
    if kind == "state":
        raise RuntimeError(code)
    if kind == "diagnostics":
        raise RecoveryDiagnosticsError(code)
    raise RecoveryContractError(code)


def _mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise RuntimeError("Guard daemon recovery runtime sent an invalid reply.")
    return cast(dict[str, object], value)


def load_recovery_status(guard_home: Path, operation_id: object) -> dict[str, object]:
    return _mapping(_native_store_call(guard_home, {"op": "status", "operation_id": str(operation_id)}))


def load_recovery_report(guard_home: Path, operation_id: object) -> dict[str, object]:
    return _mapping(_native_store_call(guard_home, {"op": "diagnostics", "operation_id": str(operation_id)}))
