from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.consumer import projection
from codex_plugin_scanner.guard.native_guard_store import CONSUMER_HISTORY_FEATURE, GUARD_STORE_FEATURE

HISTORY = {"inventory_item": None, "decision_counts": {}, "event_names": [], "advisories": []}


@pytest.mark.parametrize("mode", ["old", "current", "compat", "malformed", "error", "unavailable"])
def test_history_capability_and_no_retry(monkeypatch, mode):
    calls = []

    class Store:
        def _native_store_call(self, method, args):
            calls.append(("native", method, args))
            if mode in ("error", "unavailable"):
                raise RuntimeError("native operation failed")
            if mode == "compat":
                return {"outcome": "legacy_decode_required"}
            if mode == "malformed":
                return {"outcome": "legacy_decode_required", "extra": True}
            return {"outcome": "history", "history": HISTORY}

    def legacy(*args):
        calls.append(("legacy",))
        return HISTORY

    features = (GUARD_STORE_FEATURE,) if mode == "old" else (GUARD_STORE_FEATURE, CONSUMER_HISTORY_FEATURE)
    status = SimpleNamespace(
        available=mode != "unavailable",
        compatible=True,
        identity=object(),
        capabilities=SimpleNamespace(features=features),
    )
    monkeypatch.setattr(projection, "GuardStore", Store)
    monkeypatch.setattr(projection, "_legacy_history", legacy)
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: status)
    if mode == "malformed":
        with pytest.raises(ValueError, match="native_consumer_history_invalid"):
            projection._history(Store(), "h", "a", "p")
    elif mode in ("error", "unavailable"):
        with pytest.raises(RuntimeError, match="native operation failed"):
            projection._history(Store(), "h", "a", "p")
    else:
        assert projection._history(Store(), "h", "a", "p") == HISTORY
    assert [call[0] for call in calls] == {
        "old": ["legacy"],
        "current": ["native"],
        "compat": ["native", "legacy"],
        "malformed": ["native"],
        "error": ["native"],
        "unavailable": ["native"],
    }[mode]
    if calls[0][0] == "native":
        assert calls[0][1] == "consumer_artifact_history"
        assert {key: calls[0][2][key] for key in ("harness", "artifact_id", "publisher")} == {
            "harness": "h",
            "artifact_id": "a",
            "publisher": "p",
        }


def test_shared_scope_uses_original_methods_before_runtime_resolution(monkeypatch):
    from contextlib import contextmanager

    from codex_plugin_scanner.guard.store_connection_scope import connection_scope, owns_scope

    class Store:
        @contextmanager
        def _connect(self, *, connection_only):
            assert connection_only
            yield object()

    store = Store()
    calls = []
    monkeypatch.setattr(projection, "GuardStore", Store)
    monkeypatch.setattr(projection, "_legacy_history", lambda *args: calls.append(args) or HISTORY)

    def reject_status():
        raise AssertionError("resolved runtime inside shared scope")

    monkeypatch.setattr(native_runtime, "native_runtime_status", reject_status)
    with connection_scope(store):
        assert owns_scope(store)
        assert projection._history(store, "h", "a", "p") == HISTORY
    assert calls == [(store, "h", "a", "p")]


def test_limited_python_recursion_uses_legacy_before_dispatch(monkeypatch):
    import sys

    class Store:
        def _native_store_call(self, *args):
            raise AssertionError("dispatched without enough decoder stack")

    monkeypatch.setattr(projection, "GuardStore", Store)
    monkeypatch.setattr(projection, "_legacy_history", lambda *args: HISTORY)
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda: SimpleNamespace(
            available=True,
            compatible=True,
            identity=object(),
            capabilities=SimpleNamespace(features=(GUARD_STORE_FEATURE, CONSUMER_HISTORY_FEATURE)),
        ),
    )
    monkeypatch.setattr(sys, "getrecursionlimit", lambda: 32)
    assert projection._history(Store(), "h", "a", None) == HISTORY


def exercise_real_store_history(tmp_path, monkeypatch):
    """Run against a real current runtime, or an explicitly verified prior runtime."""
    import json
    import os

    from codex_plugin_scanner.guard.store import GuardStore

    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity is not None
    assert status.capabilities is not None and GUARD_STORE_FEATURE in status.capabilities.features
    current = CONSUMER_HISTORY_FEATURE in status.capabilities.features
    if os.environ.get("HOL_GUARD_CONSUMER_HISTORY_EXPECT_PRIOR") == "1":
        assert not current
    else:
        assert current

    store = GuardStore(tmp_path / "guard-home")
    artifact = "codex:project:synthetic"
    publisher = "synthetic.publisher"
    store.add_event("older", {"artifact_id": artifact}, "2026-07-18T00:00:00Z")
    store.add_event("unrelated", {"artifact_id": "other"}, "2026-07-18T00:00:01Z")
    store.add_event("newer", {"artifact_id": artifact}, "2026-07-18T00:00:02Z")
    store.cache_advisories(
        [
            {"id": "1", "publisher": publisher, "severity": "high", "signatureVerified": True, "advisoryId": "one"},
            {"id": "2", "publisher": "unrelated", "severity": "critical"},
        ],
        "2026-07-18T00:00:00Z",
    )

    with store._connect() as connection:
        connection.execute(
            "insert into artifact_inventory(artifact_id,harness,artifact_name,artifact_type,source_scope,"
            "config_path,first_seen_at,last_seen_at,last_policy_action,artifact_hash)"
            " values(?,?,?,?,?,?,?,?,?,?)",
            (artifact, "codex", "sample", "skill", "project", "/fixture", "first", "last", "allow", "hash"),
        )
        for receipt, action in (("r1", "allow"), ("r2", "block")):
            connection.execute(
                "insert into runtime_receipts(receipt_id,harness,artifact_id,artifact_hash,policy_decision,"
                "changed_capabilities_json,provenance_summary,timestamp) values(?,?,?,?,?,?,?,?)",
                (receipt, "codex", artifact, "hash", action, "[]", "", "2026-07-18T00:00:02Z"),
            )

    expected = projection._legacy_history(store, "codex", artifact, publisher)
    assert expected == {
        "inventory_item": {"first_seen_at": "first", "last_seen_at": "last"},
        "decision_counts": {"allow": 1, "block": 1},
        "event_names": ["newer", "older"],
        "advisories": [
            {"severity": "high", "signature_verified": True, "attestation_verified": False, "advisory_id": "one"}
        ],
    }
    actual_methods = []
    native = store._native_store_call

    def watch(method, args):
        actual_methods.append(method)
        return native(method, args)

    monkeypatch.setattr(store, "_native_store_call", watch)
    assert projection._history(store, "codex", artifact, publisher) == expected
    if current:
        assert actual_methods == ["consumer_artifact_history"]
    else:
        assert "consumer_artifact_history" not in actual_methods
        assert set(actual_methods) == {
            "find_artifact_inventory_item",
            "list_events",
            "list_cached_advisories",
            "receipt_decision_counts",
        }
    actual_methods.clear()
    with store.connection_scope():
        assert projection._history(store, "codex", artifact, publisher) == expected
    assert "consumer_artifact_history" not in actual_methods

    # Malformed stored data must still surface the exact original decoder error.
    with store._connect() as connection:
        connection.execute("insert into publisher_cache values(?,?,?)", ("broken", "{", "2026-07-19T00:00:00Z"))
    with pytest.raises(json.JSONDecodeError) as baseline:
        projection._legacy_history(store, "codex", artifact, publisher)
    actual_methods.clear()
    with pytest.raises(json.JSONDecodeError) as actual:
        projection._history(store, "codex", artifact, publisher)
    assert str(actual.value) == str(baseline.value)
    if current:
        assert actual_methods[0] == "consumer_artifact_history"
    else:
        assert "consumer_artifact_history" not in actual_methods
    # No publisher still skips the corrupt advisory.
    assert projection._history(store, "codex", artifact, None)["advisories"] == []


@pytest.mark.usefixtures("native_context_digest")
def test_history_real_store_matches_legacy_and_routes_by_capability(tmp_path, monkeypatch):
    exercise_real_store_history(tmp_path, monkeypatch)
