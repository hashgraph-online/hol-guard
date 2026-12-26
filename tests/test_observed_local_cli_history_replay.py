"""Bounded history replay uses the same local CLI identity/time inputs on each peer."""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable
from codex_plugin_scanner.guard.runtime import observed_local_clis as replay
from codex_plugin_scanner.guard.store import GuardStore
from tests.guard_review_event_outbox_test_support import _request


class _Store:
    def __init__(self, rows, reply):
        self.rows = rows
        self.reply = reply
        self.calls = []

    def list_approval_requests(self, *, status, limit):
        assert status is None and limit == 500
        self.calls.append("legacy")
        return self.rows[:limit]

    def _native_store_call(self, method, args):
        assert method == replay._HISTORY_METHOD
        self.calls.append((method, args))
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def _status(*features):
    return SimpleNamespace(available=True, compatible=True, capabilities=SimpleNamespace(features=features))


def test_current_and_prior_peer_replay_have_same_order_and_retry_times(monkeypatch, tmp_path: Path) -> None:
    workspace = str(tmp_path)
    rows = [
        {"raw_command_text": " custom read ", "workspace": workspace, "last_seen_at": "2026-01-01T01:00:00+02:00"},
        {"raw_command_text": "tool:skip", "workspace": workspace},
        {"raw_command_text": "custom read", "workspace": workspace, "last_seen_at": "2026-01-01T00:00:00Z"},
        {"raw_command_text": "other read", "workspace": workspace, "created_at": "2026-01-02"},
        {"raw_command_text": "missing", "workspace": workspace, "created_at": "invalid"},
    ]
    reply = {
        "compatibility_required": False,
        "commands": [
            ["custom read", workspace, "2026-01-01T00:00:00Z"],
            ["other read", workspace, "2026-01-02"],
            ["missing", workspace, None],
        ],
    }
    store = _Store(rows, reply)
    monkeypatch.setattr(replay, "native_runtime_status", lambda: _status("guard-store-v1"))
    prior = replay._replay_commands(store, include_times=True)
    assert store.calls == ["legacy"]
    store.calls.clear()
    monkeypatch.setattr(replay, "native_runtime_status", lambda: _status("guard-store-v1", replay._HISTORY_FEATURE))
    current = replay._replay_commands(store, include_times=True)
    assert current == prior
    assert store.calls == [(replay._HISTORY_METHOD, {"include_times": True})]

    # The path finder never needs timestamps and retains its previous inputs.
    store.calls.clear()
    store.reply = {"compatibility_required": False, "commands": [[c, w, None] for c, w, _ in reply["commands"]]}
    assert replay._replay_commands(store, include_times=False) == tuple((c, w, None) for c, w, _ in prior)
    assert store.calls == [(replay._HISTORY_METHOD, {"include_times": False})]


def test_only_explicit_compatibility_uses_old_path_after_dispatch(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(replay, "native_runtime_status", lambda: _status(replay._HISTORY_FEATURE))
    rows = [{"raw_command_text": "custom", "workspace": str(tmp_path)}]
    safe = _Store(rows, {"compatibility_required": True, "commands": []})
    assert replay._replay_commands(safe, include_times=True) == (("custom", tmp_path, None),)
    assert safe.calls[-1] == "legacy"

    unknown = NativeGuardStoreUnavailable()
    unknown.reason = "native_guard_store_method_unknown"
    old_peer = _Store(rows, unknown)
    with pytest.raises(NativeGuardStoreUnavailable):
        replay._replay_commands(old_peer, include_times=True)
    assert "legacy" not in old_peer.calls

    outage = NativeGuardStoreUnavailable()
    unavailable = _Store(rows, outage)
    with pytest.raises(NativeGuardStoreUnavailable):
        replay._replay_commands(unavailable, include_times=True)
    assert "legacy" not in unavailable.calls

    malformed = _Store(rows, {"compatibility_required": True, "commands": [["custom", str(tmp_path), None]]})
    with pytest.raises(sqlite3.DatabaseError):
        replay._replay_commands(malformed, include_times=True)
    assert "legacy" not in malformed.calls


@pytest.mark.usefixtures("native_context_digest")
def test_actual_native_history_plan_matches_full_approval_queue_read(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    workspace = str(tmp_path)
    for request_id, command, stamp in (
        ("replay-a", "custom status", "2026-01-01T01:00:00+02:00"),
        ("replay-b", "custom status", "2026-01-01T00:00:00Z"),
        ("replay-c", "tool:skip", "2026-01-01T00:30:00Z"),
        ("replay-d", "other status", "2026-01-02T00:00:00Z"),
    ):
        request = replace(_request(request_id), raw_command_text=command, workspace=workspace, last_seen_at=stamp)
        store.add_approval_request(request, stamp)
    expected = replay._legacy_replay_commands(store, include_times=True)
    assert expected
    reply = store._native_store_call(replay._HISTORY_METHOD, {"include_times": True})
    assert reply == {
        "compatibility_required": False,
        "commands": [[command, str(workspace), stamp] for command, workspace, stamp in expected],
    }
