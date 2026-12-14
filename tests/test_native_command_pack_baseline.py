"""The baseline-occupancy snapshot is advisory to the existing native writer."""

from __future__ import annotations

import sqlite3
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.catalog_delivery.activation_baseline import baseline_request
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError

_METADATA = SimpleNamespace(program_digest="a" * 64, catalog_digest="b" * 64, trust_digest="c" * 64)
_TIME = "2026-01-01T00:00:00Z"


class _Store:
    def __init__(self, result: object):
        self.result = result
        self.calls: list[tuple[str, object]] = []

    def _native_store_call(self, method: str, args: object) -> object:
        self.calls.append((method, args))
        return self.result


@pytest.mark.parametrize("present", [False, True])
def test_bound_snapshot_preserves_exact_retention_metadata(present: bool) -> None:
    store = _Store({"present": present})
    assert baseline_request(store, _METADATA, recorded_at=_TIME) == (
        None if present else {**vars(_METADATA), "recorded_at": _TIME}
    )
    assert store.calls == [("command_pack_baseline_retained", {})]


@pytest.mark.parametrize("table", ["extension_control_schema_migration", "extension_command_pack_activation"])
def test_schema_missing_is_not_an_empty_slot(table: str) -> None:
    store = _Store({"state": "schema_missing", "table": table})
    with pytest.raises(sqlite3.OperationalError, match=f"no such table: {table}"):
        _ = baseline_request(store, _METADATA, recorded_at=_TIME)
    assert len(store.calls) == 1


@pytest.mark.parametrize(
    "result",
    [
        None,
        {"present": 0},
        {"present": "true"},
        {"present": False, "other": False},
        {"state": "schema_missing", "table": "unknown"},
        {"state": "refused"},
    ],
)
def test_malformed_or_refused_native_reply_cannot_request_a_baseline(result: object) -> None:
    store = _Store(result)
    with pytest.raises(NativePolicySnapshotError):
        _ = baseline_request(store, _METADATA, recorded_at=_TIME)
    assert len(store.calls) == 1


def test_native_denial_propagates_without_a_sql_fallback() -> None:
    class Denied:
        def _native_store_call(self, _method: str, _args: object) -> object:
            raise PermissionError("fixture denial")

    with pytest.raises(PermissionError, match="fixture denial"):
        _ = baseline_request(Denied(), _METADATA, recorded_at=_TIME)
