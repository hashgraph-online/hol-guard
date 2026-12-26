"""Source-test clients for Rust-owned daemon recovery storage contracts.

Only tests construct or persist recovery records via this adapter. Installed
CLI queries retain their existing read-only store transport.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

from codex_plugin_scanner.guard.native_recovery_store import _mapping, _native_store_call

DIAGNOSTICS_ARCHIVE_SCHEMA: Final = "hol-guard-recovery-diagnostics-archive.v1"
DIAGNOSTICS_STATE_NAME: Final = "daemon-recovery-diagnostics.json"
MAX_DIAGNOSTICS_BYTES: Final = 64 * 1024


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _retention_now() -> datetime | None:
    """The retention clock; `None` lets the runtime read the wall clock."""

    return None


def _store(guard_home: Path | None, op: str, **fields: object) -> object:
    request: dict[str, object] = {"op": op}
    request.update({key: value for key, value in fields.items() if value is not None})
    now = _iso(_retention_now())
    if now is not None and guard_home is not None:
        request["now"] = now
    return _native_store_call(guard_home, request)


def _public(value: object) -> object:
    """Tuples become lists, so a caller's snapshot crosses as JSON."""

    return json.loads(json.dumps(value, default=lambda item: list(item) if isinstance(item, tuple) else str(item)))


def validate_recovery_snapshot(payload: object, *, allow_inspection: bool = True) -> dict[str, object]:
    return _mapping(_store(None, "validate", snapshot=_public(payload), allow_inspection=allow_inspection))


def validate_event_sequence(previous: object, current: object) -> dict[str, object]:
    return _mapping(_store(None, "sequence", previous=_public(previous), snapshot=_public(current)))


def build_recovery_diagnostics(snapshots: object, *, generated_at: datetime | None = None) -> dict[str, object]:
    return _mapping(_store(None, "build_diagnostics", snapshots=_public(snapshots), generated_at=_iso(generated_at)))


def validate_recovery_diagnostics(value: object) -> dict[str, object]:
    return _mapping(_store(None, "validate_diagnostics", report=_public(value)))


def encode_recovery_diagnostics(value: object) -> bytes:
    report = validate_recovery_diagnostics(value)
    return json.dumps(report, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("utf-8")


def persist_recovery_diagnostics(
    guard_home: Path, snapshots: object, *, generated_at: datetime | None = None
) -> dict[str, object]:
    return _mapping(
        _store(guard_home, "persist_diagnostics", snapshots=_public(snapshots), generated_at=_iso(generated_at))
    )


def load_recovery_diagnostics(guard_home: Path) -> dict[str, object] | None:
    value = _store(guard_home, "load_diagnostics")
    return None if value is None else _mapping(value)


def recovery_diagnostics_for_operation(guard_home: Path, operation_id: str) -> dict[str, object]:
    return _mapping(_store(guard_home, "diagnostics_for", operation_id=operation_id))


def persist_recovery_snapshot(guard_home: Path, snapshot: object) -> None:
    _store(guard_home, "persist", snapshot=_public(snapshot))
