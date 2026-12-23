"""The fleet collector negotiates one owner before asking for inventory."""

from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.runtime import fleet_posture as fleet
from codex_plugin_scanner.guard.runtime import fleet_posture_aibom as aibom


@pytest.mark.parametrize("native,fail", [(False, False), (True, False), (True, True)])
def test_complete_fleet_projection_never_retries_a_selected_owner(monkeypatch, native, fail):
    calls = []
    answer = {
        "payload": {"inventory": "fixture"},
        "next_state": {},
        "mode": "full",
        "payload_bytes": 1,
        "advanced_inventory": True,
    }

    def store_call(method, args):
        calls.append("native")
        assert method == "fleet_posture_build_from_store" and "rows" not in args
        if fail:
            raise RuntimeError("synthetic selected owner unavailable")
        return answer

    store = SimpleNamespace(
        fleet_posture_state=lambda: {"full_inventory_requested": False, "last_sent": None},
        _native_store_call=store_call,
    )

    def rows(store):
        calls.append("legacy-read")
        return [{"artifact_name": "fixture"}]

    def legacy(kind, args, home):
        calls.append("legacy-build")
        assert kind == "fleet_posture_build" and args["rows"] == [[{"artifact_name": "fixture"}]]
        return answer

    def cache(*args, **kwargs):
        return SimpleNamespace(save=lambda: calls.append("cache-save"))

    def runtimes(*args, defer_cache_write=None, **kwargs):
        def save():
            calls.append("runtime-cache-save")

        if defer_cache_write is None:
            save()
        else:
            defer_cache_write(save)
        return None

    monkeypatch.setattr(fleet, "_native_inventory_owner", lambda store: native)
    monkeypatch.setattr(fleet, "runtimes_section", runtimes)
    monkeypatch.setattr(fleet, "load_hash_key", lambda *a: b"x" * 32)
    monkeypatch.setattr(fleet, "native_runner_authority", legacy)
    monkeypatch.setattr(fleet, "DiagnosticsCache", cache)
    monkeypatch.setattr(fleet, "client_facts", lambda *a: {})
    monkeypatch.setattr(fleet, "machine_section", lambda **k: {})
    monkeypatch.setattr(fleet, "policy_section", lambda *a: {})
    monkeypatch.setattr(aibom, "fleet_inventory_rows", rows)
    settings = fleet.FleetPostureSettings(SimpleNamespace(), now=datetime.now(timezone.utc), reporting_enabled=True)
    if fail:
        with pytest.raises(RuntimeError, match="selected owner unavailable"):
            fleet.build_fleet_posture_state(store, [], settings)
        assert calls == ["native"]
        return
    result = fleet.build_fleet_posture_state(store, [], settings)
    assert result.payload == answer["payload"]
    assert calls == (
        ["native", "cache-save", "runtime-cache-save"]
        if native
        else ["legacy-read", "cache-save", "runtime-cache-save", "legacy-build"]
    )


@pytest.mark.parametrize(
    "scope", ["ordinary", "relative", "alternate", "shared", "daemon", "missing", "symlink", "older"]
)
def test_scope_and_feature_are_selected_before_the_native_request(tmp_path, monkeypatch, scope):
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.store import GuardStore

    store = object.__new__(GuardStore)
    store.guard_home = tmp_path
    store.path = tmp_path / "guard.db"
    store._guard_source = "default"
    store._daemon_managed_schema = False
    if scope != "missing":
        store.path.touch()
    if scope == "relative":
        store.guard_home = Path("relative")
        store.path = store.guard_home / "guard.db"
    elif scope == "alternate":
        store.path = tmp_path / "different.db"
        store.path.touch()
    elif scope == "shared":
        store._guard_source = "other"
    elif scope == "daemon":
        store._daemon_managed_schema = True
    elif scope == "symlink":
        store.path.unlink()
        try:
            store.path.symlink_to(tmp_path / "absent.db")
        except OSError:
            pytest.skip("fixture cannot create a symlink")
    checks = []

    def status():
        checks.append("status")
        features = [] if scope == "older" else ["native-fleet-posture-store-projection-v1"]
        return SimpleNamespace(
            available=True, compatible=True, identity=object(), capabilities=SimpleNamespace(features=features)
        )

    monkeypatch.setattr(native_runtime, "native_runtime_status", status)
    assert fleet._native_inventory_owner(store) is (scope == "ordinary")
    assert checks == (["status"] if scope in {"ordinary", "older"} else [])
