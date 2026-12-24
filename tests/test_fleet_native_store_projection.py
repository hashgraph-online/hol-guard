"""Synthetic host order tests: no diagnostic probes are launched."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.runtime import fleet_posture as fleet
from codex_plugin_scanner.guard.runtime import fleet_posture_aibom as aibom


@pytest.mark.parametrize(
    "route",
    [
        "prior",
        "unsupported",
        "prepare_refusal",
        "malformed",
        "prepared",
        "finish_refusal",
        "finish_invalid",
        "finish_invalid_state",
        "probe_refusal",
        "legacy_refusal",
    ],
)
def test_prepare_order_and_no_repeated_probes_or_source_reads(monkeypatch, route):
    calls = []
    home = Path("/synthetic")
    answer = {
        "payload": {"inventory": "fixture"},
        "next_state": {},
        "mode": "full",
        "payload_bytes": 1,
        "advanced_inventory": True,
    }

    def prepare(method, args):
        calls.append("prepare")
        assert method == "fleet_inventory_prepare_v3"
        assert set(args) == {"hash_key", "last", "now", "force_full", "detail", "max_payload_bytes"}
        if route == "prepare_refusal":
            raise RuntimeError("synthetic failure")
        if route in {"unsupported", "legacy_refusal"}:
            return {"status": "legacy_required"}
        if route == "malformed":
            return {"status": "prepared", "prepared": {}}
        binding = hashlib.sha256(
            json.dumps(
                {"domain": "fleet-inventory-stateless-v3", "home": str(home), "known": args},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
        ).hexdigest()
        item = {
            "kind": "skill",
            "name": "fixture",
            "version": None,
            "hash": None,
            "harness": "codex",
            "source": "project",
            "pathHash": "sha256:" + "a" * 64,
            "firstSeenAt": "2026-11-02T12:00:00Z",
            "lastSeenAt": "2026-11-02T12:00:00Z",
        }
        return {
            "status": "prepared",
            "prepared": {
                "schema": "fleet-inventory-prepared.v3",
                "binding": binding,
                "old_rows_ascii": 4096,
                "old_rows_utf8": 4000,
                "data": {
                    "plan": {
                        "current_count": 1,
                        "changed_count": 1,
                        "gone_count": 0,
                        "detail": True,
                        "refreshing": True,
                        "resuming": False,
                        "reset": [],
                        "changed": [{"key": "a" * 32, "item": item}],
                        "gone": [],
                    },
                    "facts": {
                        "count": 1,
                        "digest": "sha256:" + "b" * 64,
                        "harnesses": {"codex": {"count": 1, "digest": "sha256:" + "b" * 64}},
                    },
                },
            },
        }

    def old_rows(store):
        calls.append("legacy-read")
        if route == "legacy_refusal":
            raise RuntimeError("synthetic failure")
        return [{"artifact_name": "fixture"}]

    def runner(kind, args, home):
        calls.append(kind)
        if kind == "fleet_inventory_finish_v3":
            assert "rows" not in args and args["prepared"]["schema"] == "fleet-inventory-prepared.v3"
            if route == "finish_refusal":
                raise RuntimeError("synthetic failure")
            if route == "finish_invalid":
                return {**answer, "payload": None}
            if route == "finish_invalid_state":
                return {**answer, "next_state": {"itemsPatch": {"set": [1]}}}
        else:
            assert kind == "fleet_posture_build" and args["rows"] == [[{"artifact_name": "fixture"}]]
        return answer

    def lookup(harness, context):
        calls.append("probe")
        if route == "probe_refusal":
            raise RuntimeError("synthetic failure")
        return None

    def cache(*args, **kwargs):
        return SimpleNamespace(lookup=lookup, save=lambda: calls.append("cache-save"))

    def runtimes(*args, defer_save=None, **kwargs):
        calls.append("runtime-observation")

        def save():
            calls.append("runtime-cache-save")

        if defer_save is None:
            save()
        else:
            defer_save(save)
        return None

    store = SimpleNamespace(
        guard_home=home,
        fleet_posture_state=lambda: {"full_inventory_requested": False, "last_sent": None},
        _native_store_call=prepare,
    )
    monkeypatch.setattr(fleet, "_native_inventory_owner", lambda store: route != "prior")
    monkeypatch.setattr(fleet, "runtimes_section", runtimes)
    monkeypatch.setattr(fleet, "load_hash_key", lambda *a: b"x" * 32)
    monkeypatch.setattr(fleet, "native_runner_authority", runner)
    monkeypatch.setattr(fleet, "DiagnosticsCache", cache)
    monkeypatch.setattr(fleet, "client_facts", lambda *a: {})
    monkeypatch.setattr(fleet, "machine_section", lambda **k: {})
    monkeypatch.setattr(fleet, "policy_section", lambda *a: {})
    monkeypatch.setattr(aibom, "fleet_inventory_rows", old_rows)
    settings = fleet.FleetPostureSettings(SimpleNamespace(), now=datetime.now(timezone.utc), reporting_enabled=True)
    if route in {"prepare_refusal", "malformed", "finish_refusal", "finish_invalid", "probe_refusal", "legacy_refusal"}:
        with pytest.raises(RuntimeError):
            fleet.build_fleet_posture_state(store, ["codex"], settings)
    elif route == "finish_invalid_state":
        with pytest.raises(TypeError):
            fleet.build_fleet_posture_state(store, ["codex"], settings)
    else:
        assert fleet.build_fleet_posture_state(store, ["codex"], settings).payload == answer["payload"]
    assert (
        calls
        == {
            "prior": [
                "legacy-read",
                "probe",
                "cache-save",
                "runtime-observation",
                "runtime-cache-save",
                "fleet_posture_build",
            ],
            "unsupported": [
                "prepare",
                "legacy-read",
                "probe",
                "cache-save",
                "runtime-observation",
                "runtime-cache-save",
                "fleet_posture_build",
            ],
            "legacy_refusal": ["prepare", "legacy-read"],
            "prepare_refusal": ["prepare"],
            "malformed": ["prepare"],
            "prepared": [
                "prepare",
                "probe",
                "runtime-observation",
                "fleet_inventory_finish_v3",
                "cache-save",
                "runtime-cache-save",
            ],
            "finish_refusal": ["prepare", "probe", "runtime-observation", "fleet_inventory_finish_v3"],
            "finish_invalid": ["prepare", "probe", "runtime-observation", "fleet_inventory_finish_v3"],
            "finish_invalid_state": ["prepare", "probe", "runtime-observation", "fleet_inventory_finish_v3"],
            "probe_refusal": ["prepare", "probe"],
        }[route]
    )


def test_default_fleet_runner_warm_and_cold_envelope_budget_have_equal_width():
    from codex_plugin_scanner.guard.native_context import _COLD_START_ALLOWANCE_SECONDS
    from codex_plugin_scanner.guard.native_runner_authority import _CALL

    assert _CALL.timeout_seconds == 5.0
    assert _COLD_START_ALLOWANCE_SECONDS == 3.0
    assert (
        len(str(round(_CALL.timeout_seconds * 1000)))
        == len(str(round((_CALL.timeout_seconds + _COLD_START_ALLOWANCE_SECONDS) * 1000)))
        == 4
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
        features = [] if scope == "older" else ["native-fleet-posture-stateless-v3"]
        return SimpleNamespace(
            available=True, compatible=True, identity=object(), capabilities=SimpleNamespace(features=features)
        )

    monkeypatch.setattr(native_runtime, "native_runtime_status", status)
    assert fleet._native_inventory_owner(store) is (scope == "ordinary")
    assert checks == (["status"] if scope in {"ordinary", "older"} else [])


def test_known_shape_incompatible_selects_legacy_before_prepare_dispatch(monkeypatch):
    called = []
    store = SimpleNamespace(guard_home=Path("/synthetic"), _native_store_call=lambda *args: called.append(args))
    monkeypatch.setattr(fleet, "_native_inventory_owner", lambda store: True)
    for invalid in ([0] * 4097, 2**80, 1.5, "\ud800"):
        assert (
            fleet._prepare_inventory(
                store,
                hash_key=b"x" * 32,
                last={"synthetic": invalid},
                now=datetime.now(timezone.utc),
                force_full=False,
                detail=True,
            )
            is None
        )
    assert not called


@pytest.mark.parametrize("cached", [False, True])
def test_runtime_cache_can_wait_for_a_valid_fleet_finish(monkeypatch, cached):
    from codex_plugin_scanner.guard.runtime import fleet_posture_runtimes as runtimes

    section = {"status": "partial"}
    writes = []
    pending = []
    store = SimpleNamespace(
        fleet_posture_cached_runtimes=lambda **kwargs: section if cached else None,
        record_fleet_posture_runtimes=lambda **kwargs: writes.append(kwargs),
    )
    monkeypatch.setattr(runtimes, "_advisory_bundle", lambda store: (None, None))
    monkeypatch.setattr(runtimes, "_cache_scope", lambda *args: "fixture-scope")
    monkeypatch.setattr(runtimes, "_observe", lambda *args: {"advisory_source": {"valid_until": 123}})
    monkeypatch.setattr(runtimes, "project_runtime_posture", lambda *args, **kwargs: section)
    now = datetime.now(timezone.utc)
    context = SimpleNamespace(guard_home=Path("/synthetic"))
    assert runtimes.runtimes_section(store, context, hash_key=b"fixture", now=now, defer_save=pending.append) == section
    assert not writes
    if cached:
        assert not pending
    else:
        assert len(pending) == 1
        pending[0]()
        assert writes == [{"scope": "fixture-scope", "section": section, "valid_until": 123, "now": runtimes.iso(now)}]
