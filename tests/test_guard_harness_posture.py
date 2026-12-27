"""Per-harness protection posture: config, MDM locks, auto-revert, native carrier."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import codex_plugin_scanner.guard.config as config_module
import codex_plugin_scanner.guard.native_policy_snapshot_harness_postures as posture_sidecar
from codex_plugin_scanner.guard.codex_hook_launch_runtime import BoundedHookProcessResult
from codex_plugin_scanner.guard.config import (
    GuardConfig,
    load_guard_config,
    maybe_auto_revert_watch,
    resolve_risk_action,
    update_guard_settings,
)
from codex_plugin_scanner.guard.harness_posture import (
    config_for_harness,
    harness_posture_status,
    harness_posture_summary,
    known_harness_ids,
    protection_settings_payload,
)
from codex_plugin_scanner.guard.mdm.contracts import ManagedPolicy, ManagedPolicyState
from codex_plugin_scanner.guard.native_policy_snapshot_codec import derive_native_policy_verifier_key
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_harness_postures import (
    sidecar_generation_to_retire,
)
from codex_plugin_scanner.guard.store import GuardStore
from tests.python_oracles.native_harness_postures import signed_watch_ends, write_harness_postures_sidecar


def test_native_posture_commit_requires_the_persisted_override_receipt(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    postures = {"claude-code": "watch"}
    watch_ends = (None, {"claude-code": 123_456})
    response = json.dumps({"harness_postures": postures})

    def native_process(path, args, *, input_text, timeout_seconds, bounded_input_deadline, output_limit):
        assert path == runtime
        assert args == ("policy-snapshot-commit-postures", "--stdin")
        assert json.loads(input_text) == {
            "guard_home": str(tmp_path),
            "generation": 11,
            "resident_confirmation": {"resident_generation": 7},
            "policy_digest": "b" * 64,
            "postures": {
                "harness_postures": postures,
                "harness_watch_ends_at_us": watch_ends[1],
                "watch_ends_at_us": None,
            },
        }
        assert timeout_seconds > 0
        assert bounded_input_deadline > timeout_seconds
        assert output_limit == 16 * 1024
        return BoundedHookProcessResult(0, response, False, False)

    monkeypatch.setattr(posture_sidecar, "_run_native_process_result", native_process)
    options = dict(
        generation=11,
        policy_digest="b" * 64,
        postures=postures,
        watch_ends=watch_ends,
        resident_confirmation={"resident_generation": 7},
    )
    assert posture_sidecar.commit_native_harness_postures(runtime, tmp_path, **options) == postures
    response = '{"harness_postures":{}}'
    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_posture_commit_failed"):
        posture_sidecar.commit_native_harness_postures(runtime, tmp_path, **options)


@pytest.mark.parametrize(
    ("stderr", "timed_out", "cause", "busy"),
    [
        ("native_policy_snapshot_posture_ack_changed\n", False, "native_policy_snapshot_posture_ack_changed", False),
        ("native_policy_snapshot_posture_commit_busy\n", False, "native_policy_snapshot_posture_commit_busy", True),
        ("could not open /synthetic/path\n", False, "no_code", False),
        ("", True, "timed_out", False),
    ],
)
def test_a_refused_posture_commit_logs_the_runtime_cause(tmp_path, monkeypatch, stderr, timed_out, cause, busy):
    recorded = []
    monkeypatch.setattr(
        posture_sidecar,
        "_run_native_process_result",
        lambda *_args, **_kwargs: BoundedHookProcessResult(1, "", False, timed_out, stderr=stderr),
    )
    monkeypatch.setattr(posture_sidecar, "record_reason", lambda event, detail: recorded.append((event, detail)))
    with pytest.raises(NativePolicySnapshotError, match=r"^native_policy_snapshot_posture_commit_failed$") as refusal:
        posture_sidecar.commit_native_harness_postures(
            tmp_path / "runtime",
            tmp_path,
            generation=11,
            policy_digest="b" * 64,
            postures={},
            watch_ends=(None, {}),
            resident_confirmation={},
        )
    assert recorded == [("native_policy_posture_commit_failed", f"cause={cause}")]
    assert isinstance(refusal.value, posture_sidecar.PostureCommitBusyError) is busy


@pytest.mark.parametrize(
    ("never_started", "code"),
    [
        # A helper whose launcher was lost may have written the record.
        (False, "native_policy_snapshot_posture_commit_failed"),
        (True, "native_policy_snapshot_helper_refused"),
    ],
)
def test_a_commit_that_never_ran_is_told_apart_from_a_refused_one(tmp_path, monkeypatch, never_started, code):
    monkeypatch.setattr(
        posture_sidecar,
        "_run_native_process_result",
        lambda *_args, **_kwargs: BoundedHookProcessResult(
            None, "", False, False, containment_failed=True, never_started=never_started
        ),
    )
    with pytest.raises(NativePolicySnapshotError, match=f"^{code}$") as refusal:
        posture_sidecar.commit_native_harness_postures(
            tmp_path / "runtime",
            tmp_path,
            generation=11,
            policy_digest="b" * 64,
            postures={},
            watch_ends=(None, {}),
            resident_confirmation={},
        )
    # A commit that never ran must not force a later policy generation.
    assert isinstance(refusal.value, posture_sidecar.PostureCommitBusyError) is never_started


def test_earlier_runtime_uses_bundled_posture_retirement_plan(tmp_path, monkeypatch):
    runtime = tmp_path / "bundled-runtime"
    features = (posture_sidecar.POSTURE_RETIREMENT_PLAN_FEATURE,)
    deadlines = []

    def status(*, deadline_monotonic, compatible_features):
        deadlines.append(deadline_monotonic)
        return SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=runtime),
            capabilities=SimpleNamespace(features=compatible_features),
        )

    monkeypatch.setattr(posture_sidecar, "native_runtime_status", lambda **kw: status(**kw, compatible_features=()))
    monkeypatch.setattr(
        posture_sidecar, "native_bundled_helper_status", lambda **kw: status(**kw, compatible_features=features)
    )
    response = '{"retire_after_generation": 7}'

    def native_process(path, args, *, input_text, timeout_seconds, bounded_input_deadline, output_limit):
        assert path == runtime
        assert args == ("policy-snapshot-plan-posture-retirement", "--stdin")
        assert deadlines[-2:] == [bounded_input_deadline, bounded_input_deadline]
        assert timeout_seconds > 0
        assert output_limit == 16 * 1024
        assert json.loads(input_text) == {
            "guard_home": str(tmp_path),
            "postures": {
                "harness_postures": {"codex": "watch"},
                "harness_watch_ends_at_us": {"codex": 100},
                "watch_ends_at_us": None,
            },
        }
        return response

    monkeypatch.setattr(posture_sidecar, "_run_native_process", native_process)
    options = dict(postures={"codex": "watch"}, watch_ends=(None, {"codex": 100}))
    assert sidecar_generation_to_retire(tmp_path, **options) == 7
    response = '{"retire_after_generation": null}'
    assert sidecar_generation_to_retire(tmp_path, **options) is None
    response = '{"retire_after_generation": true}'
    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_posture_retirement_invalid"):
        sidecar_generation_to_retire(tmp_path, **options)


def _managed(settings: dict[str, object], locked: set[str]) -> ManagedPolicyState:
    policy = ManagedPolicy(
        schema_version="1",
        settings=settings,
        locked_settings=frozenset(locked),
        content_hash="a" * 64,
    )
    return ManagedPolicyState("active", "machine-policy-fixture", policy=policy)


def test_harness_override_is_merge_patch_and_null_clears(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    update_guard_settings(guard_home, {"harness_postures": {"codex": "watch", "claude-code": "extra_careful"}})
    config = update_guard_settings(guard_home, {"harness_postures": {"codex": None}})
    assert config.harness_postures == {"claude-code": "extra_careful"}
    assert "codex" not in (config.harness_watch_entered_at or {})
    config = update_guard_settings(guard_home, {"harness_postures": {"claude-code": "inherit"}})
    assert not config.harness_postures


def test_invalid_harness_posture_is_rejected(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    with pytest.raises(ValueError):
        update_guard_settings(guard_home, {"harness_postures": {"codex": "off"}})


def test_reselecting_watch_refreshes_entered_at(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    first = update_guard_settings(guard_home, {"harness_postures": {"codex": "watch"}})
    config_path = guard_home / "config.toml"
    stale = (datetime.now(timezone.utc) - timedelta(hours=20)).isoformat()
    text = config_path.read_text(encoding="utf-8").replace(first.harness_watch_entered_at["codex"], stale)
    config_path.write_text(text, encoding="utf-8")
    assert load_guard_config(guard_home).harness_watch_entered_at["codex"] == stale
    second = update_guard_settings(guard_home, {"harness_postures": {"codex": "watch"}})
    assert second.harness_watch_entered_at["codex"] != stale


def test_harness_watch_auto_reverts_to_inherit_after_window(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    update_guard_settings(guard_home, {"harness_postures": {"codex": "watch", "cursor": "watch"}})
    assert maybe_auto_revert_watch(guard_home).harness_postures == {"codex": "watch", "cursor": "watch"}
    later = datetime.now(timezone.utc) + timedelta(hours=25)
    reverted = maybe_auto_revert_watch(guard_home, now=later)
    assert not reverted.harness_postures
    assert reverted.protection_posture == "protected"


def test_harness_watch_auto_revert_ignores_unparseable_stamp(tmp_path: Path) -> None:
    from dataclasses import replace

    from codex_plugin_scanner.guard.harness_posture import watch_auto_revert_due

    guard_home = tmp_path / ".hol-guard"
    update_guard_settings(guard_home, {"harness_postures": {"codex": "watch"}})
    config = load_guard_config(guard_home)
    broken = replace(config, harness_watch_entered_at={"codex": "not-a-timestamp"})
    later = datetime.now(timezone.utc) + timedelta(hours=500)
    assert watch_auto_revert_due(broken, now=later) == (False, ())


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param({"harnesses": {}}, id="missing-posture-deadline"),
        pytest.param({"protection_posture": None}, id="missing-harnesses"),
        pytest.param({"protection_posture": "soon", "harnesses": {}}, id="text-deadline"),
        pytest.param({"protection_posture": None, "harnesses": {"codex": True}}, id="bool-harness-deadline"),
    ],
)
def test_a_malformed_watch_deadline_answer_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: dict[str, object]
) -> None:
    from codex_plugin_scanner.guard import harness_posture
    from codex_plugin_scanner.guard.config_file_io import ConfigFileTrustError

    monkeypatch.setattr(harness_posture, "resolve_native_guard_config", lambda _op, _fields: answer)
    config = load_guard_config(tmp_path / ".hol-guard")

    with pytest.raises(ConfigFileTrustError, match="native_guard_config_invalid"):
        harness_posture.watch_auto_revert_due(config)


def test_harness_watch_auto_revert_disabled_with_zero_hours(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    update_guard_settings(guard_home, {"watch_auto_revert_hours": 0, "harness_postures": {"codex": "watch"}})
    later = datetime.now(timezone.utc) + timedelta(hours=500)
    assert maybe_auto_revert_watch(guard_home, now=later).harness_postures == {"codex": "watch"}


def test_extra_careful_override_strengthens_risk_actions(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    config = update_guard_settings(
        guard_home, {"protection_posture": "protected", "harness_postures": {"codex": "extra_careful"}}
    )
    assert resolve_risk_action(config, "network_egress", harness="codex") == "require-reapproval"
    assert resolve_risk_action(config, "network_egress", harness="claude-code") != "require-reapproval"


def test_config_for_harness_applies_override_and_noops_without_one(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    config = update_guard_settings(guard_home, {"harness_postures": {"codex": "watch"}})
    scoped = config_for_harness(config, "codex")
    assert scoped.mode == "observe" and scoped.protection_posture == "watch"
    assert config_for_harness(config, "claude-code") is config


def test_config_for_harness_derives_the_mode_and_level_its_posture_implies(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    config = update_guard_settings(
        guard_home, {"protection_posture": "protected", "harness_postures": {"codex": "extra_careful"}}
    )
    scoped = config_for_harness(config, "codex")
    assert (scoped.protection_posture, scoped.mode, scoped.security_level) == ("extra_careful", "enforce", "strict")
    assert scoped.protection_posture_explicit is True
    # Watch keeps the level it found rather than loosening it.
    watching = config_for_harness(update_guard_settings(guard_home, {"harness_postures": {"codex": "watch"}}), "codex")
    assert (watching.mode, watching.security_level) == ("observe", config.security_level)


def test_managed_lock_rejects_local_watch_write(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    state = _managed({"protection_posture": "protected"}, {"protection_posture"})
    monkeypatch.setattr(config_module, "load_managed_policy", lambda: state)
    config = update_guard_settings(guard_home, {"harness_postures": {"codex": "extra_careful"}})
    assert config.harness_postures == {"codex": "extra_careful"}
    with pytest.raises(ValueError):
        update_guard_settings(guard_home, {"harness_postures": {"codex": "watch"}})
    with pytest.raises(ValueError):
        update_guard_settings(guard_home, {"harness_postures": {"codex": "protected"}})


def test_managed_harness_postures_lock_replaces_local_map(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    update_guard_settings(guard_home, {"harness_postures": {"codex": "watch"}})
    locked = load_guard_config(
        guard_home,
        managed_policy_state=_managed({"harness_postures": {"cursor": "extra_careful"}}, {"harness_postures"}),
    )
    assert locked.harness_postures == {"cursor": "extra_careful"}


def test_status_summary_lists_overrides_and_effective_watch(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    config = update_guard_settings(guard_home, {"harness_postures": {"codex": "watch"}})
    summary = harness_posture_summary(config)
    assert summary["harness_postures"] == {"codex": "watch"}
    assert summary["harnesses_in_watch"] == ["codex"]


def test_settings_set_protection_payload_for_harness_and_inherit() -> None:
    assert protection_settings_payload("watch", harness="codex", inherit=False) == {
        "harness_postures": {"codex": "watch"}
    }
    assert protection_settings_payload(None, harness="codex", inherit=True) == {"harness_postures": {"codex": None}}
    assert protection_settings_payload("watch", harness=None, inherit=False)["protection_posture"] == "watch"


def test_sidecar_writer_signs_the_generation_and_digest(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    store._policy_integrity_secret_material(create=True)
    digest = "d" * 64
    write_harness_postures_sidecar(store, generation=3, policy_digest=digest, postures={"codex": "watch"})
    sidecar = tmp_path / "guard-home" / "native-runtime" / "harness-postures-v1.json"
    document = json.loads(sidecar.read_text(encoding="utf-8"))
    assert document["generation"] == 3
    assert document["policy_digest"] == digest
    assert document["harness_postures"] == {"codex": "watch"}


def test_sidecar_without_postures_signs_an_empty_override_map(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    store._policy_integrity_secret_material(create=True)
    digest = "d" * 64
    write_harness_postures_sidecar(store, generation=1, policy_digest=digest, postures={"codex": "watch"})
    assert write_harness_postures_sidecar(store, generation=2, policy_digest=digest, postures={}) == {}

    document = json.loads(
        (tmp_path / "guard-home" / "native-runtime" / "harness-postures-v1.json").read_text(encoding="utf-8")
    )
    assert document["generation"] == 2
    assert document["harness_postures"] == {}
    master_key, _ = store._policy_integrity_secret_material(create=False)
    assert master_key is not None
    verifier_key = derive_native_policy_verifier_key(master_key)
    assert (
        document["mac"]
        == hmac.new(
            verifier_key,
            b"hol-guard/harness-postures/v2\0"
            + json.dumps(
                {
                    "generation": 2,
                    "harness_postures": {},
                    "harness_watch_ends_at_us": {},
                    "policy_digest": digest,
                    "watch_ends_at_us": 0,
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    )


def test_sidecar_signs_when_each_watch_ends(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    store._policy_integrity_secret_material(create=True)
    digest = "d" * 64
    sidecar = tmp_path / "guard-home" / "native-runtime" / "harness-postures-v1.json"
    postures = {"codex": "watch", "cursor": "protected"}
    write_harness_postures_sidecar(
        store,
        generation=3,
        policy_digest=digest,
        postures=postures,
        watch_ends=(None, {"codex": 1_700_000_000_000_000, "cursor": 5}),
    )
    document = json.loads(sidecar.read_text(encoding="utf-8"))
    # Only a Watch override keeps a deadline.
    assert document["harness_watch_ends_at_us"] == {"codex": 1_700_000_000_000_000}
    assert document["watch_ends_at_us"] is None
    assert document["harness_postures"] == postures

    # Deadlines that could not be resolved sign every Watch as already over.
    write_harness_postures_sidecar(store, generation=4, policy_digest=digest, postures=postures)
    document = json.loads(sidecar.read_text(encoding="utf-8"))
    assert document["harness_watch_ends_at_us"] == {"codex": 0}
    assert document["watch_ends_at_us"] == 0


def test_a_changed_sidecar_retires_its_generation(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    store._policy_integrity_secret_material(create=True)
    digest = "d" * 64
    watch = {"codex": "watch"}
    ends = signed_watch_ends(watch, (None, {"codex": 9}))
    assert sidecar_generation_to_retire(store.guard_home, postures=watch, watch_ends=ends) is None
    write_harness_postures_sidecar(
        store, generation=3, policy_digest=digest, postures=watch, watch_ends=(None, {"codex": 9})
    )
    assert sidecar_generation_to_retire(store.guard_home, postures=watch, watch_ends=ends) is None
    assert sidecar_generation_to_retire(store.guard_home, postures={}, watch_ends=(None, {})) == 3
    moved = signed_watch_ends(watch, (None, {"codex": 10}))
    assert sidecar_generation_to_retire(store.guard_home, postures=watch, watch_ends=moved) == 3


def test_full_settings_save_keeps_global_watch_timer(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    first = update_guard_settings(guard_home, {"protection_posture": "watch"})
    assert first.watch_entered_at is not None
    config_path = guard_home / "config.toml"
    stale = (datetime.now(timezone.utc) - timedelta(hours=20)).isoformat()
    config_path.write_text(
        config_path.read_text(encoding="utf-8").replace(first.watch_entered_at, stale), encoding="utf-8"
    )
    dashboard_save = {
        "mode": "observe",
        "security_level": first.security_level,
        "protection_posture": "watch",
        "protection_posture_explicit": True,
        "watch_auto_revert_hours": 12,
    }
    assert update_guard_settings(guard_home, dashboard_save).watch_entered_at == stale
    assert update_guard_settings(guard_home, {"protection_posture": "watch"}).watch_entered_at != stale


def test_extra_careful_override_floors_app_risk_actions(tmp_path: Path) -> None:
    guard_home = tmp_path / ".hol-guard"
    config = update_guard_settings(
        guard_home,
        {
            "protection_posture": "protected",
            "harness_postures": {"codex": "extra_careful"},
            "harness_risk_actions": {"codex": {"network_egress": "allow"}},
        },
    )
    assert resolve_risk_action(config, "network_egress", harness="codex") == "require-reapproval"


def test_legacy_posture_commit_requires_a_verified_bundled_runtime(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runtime = tmp_path / "bundled-runtime"
    features = (posture_sidecar.POSTURE_COMMIT_FEATURE, posture_sidecar.POSTURE_RESIDENT_CONFIRMATION_FEATURE)
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=runtime),
        capabilities=SimpleNamespace(features=features),
    )
    monkeypatch.setattr(posture_sidecar, "native_bundled_helper_status", lambda **_kw: status)
    previous = tmp_path / "previous-runtime"
    assert posture_sidecar.posture_commit_runtime(previous, features) == previous
    assert posture_sidecar.posture_commit_runtime(previous, ()) == runtime
    assert posture_sidecar.posture_commit_runtime(previous, features[:1]) == runtime
    status.capabilities.features = features[:1]
    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_runtime_unavailable"):
        posture_sidecar.posture_commit_runtime(previous, features[:1])
    status.capabilities.features = features
    status.compatible = False
    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_runtime_unavailable"):
        posture_sidecar.posture_commit_runtime(tmp_path / "previous-runtime", ())


def test_an_unoverridden_harness_does_not_ask_the_runtime(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def boom(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise AssertionError("runtime")

    monkeypatch.setattr("codex_plugin_scanner.guard.harness_posture.resolve_native_guard_config", boom)
    config = GuardConfig(guard_home=tmp_path, workspace=None, harness_postures={"codex": "watch"})
    assert config_for_harness(config, "claude-code") is config


def test_status_asks_the_runtime_once(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    harnesses = known_harness_ids()
    calls = {"n": 0}

    def fake(_op: str, _fields: object) -> dict[str, object]:
        calls["n"] += 1
        view = {"posture": "protected", "mode": "enforce", "security_level": "standard"}
        return {
            "baseline": "protected",
            "effective": {harness: "protected" for harness in harnesses},
            "views": {harness: view for harness in harnesses},
        }

    monkeypatch.setattr("codex_plugin_scanner.guard.harness_posture.resolve_native_guard_config", fake)
    rows = harness_posture_status(GuardConfig(guard_home=tmp_path, workspace=None))
    assert calls["n"] == 1
    assert [row["harness"] for row in rows] == list(harnesses)
    summary = harness_posture_summary(GuardConfig(guard_home=tmp_path, workspace=None))
    assert calls["n"] == 2
    assert summary["harnesses_in_watch"] == []
