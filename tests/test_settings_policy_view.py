from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_guard_config as native
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard import settings_policy_view as bridge
from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.config_constants import VALID_RISK_ACTION_KEYS
from codex_plugin_scanner.guard.config_file_io import ConfigFileTrustError


def _config():
    return GuardConfig(
        guard_home=Path("/synthetic/guard"),
        workspace=None,
        harness_postures={"codex": "watch"},
        harness_watch_entered_at={"codex": "stamp"},
    )


def _answer():
    return {
        "baseline": "protected",
        "harness_postures_effective": {"codex": "watch"},
        "harness_posture_status": [
            {
                "harness": "codex",
                "posture": "watch",
                "override": "watch",
                "inherited": False,
                "watch_entered_at": "stamp",
            }
        ],
        "harness_postures_locked": False,
        "risk_actions": dict.fromkeys(VALID_RISK_ACTION_KEYS, "review"),
    }


def test_combined_settings_shape_preserves_ordinary_rows(monkeypatch):
    monkeypatch.setattr(bridge, "known_harness_ids", lambda: ("codex",))
    calls = []

    def answer(op, fields, *, feature):
        calls.append((op, fields, feature))
        return _answer()

    monkeypatch.setattr(bridge, "resolve_optional_guard_config", answer)
    result = bridge.settings_policy_view(_config())
    assert result == {k: v for k, v in _answer().items() if k != "baseline"}
    assert calls[0][0] == "settings_policy_view" and calls[0][2] == bridge.SETTINGS_VIEW_FEATURE
    assert calls[0][1]["watch"]["harness_watch_entered_at"] == {"codex": "stamp"}
    assert len(calls) == 1


@pytest.mark.parametrize(
    "field,value",
    [
        ("baseline", "unknown"),
        ("harness_postures_effective", {}),
        ("harness_posture_status", []),
        ("harness_postures_locked", True),
        ("risk_actions", {}),
    ],
)
def test_invalid_view_result_fails_closed(monkeypatch, field, value):
    monkeypatch.setattr(bridge, "known_harness_ids", lambda: ("codex",))
    answer = {**_answer(), field: value}
    monkeypatch.setattr(bridge, "resolve_optional_guard_config", lambda *a, **k: answer)
    monkeypatch.setattr(bridge, "_legacy", lambda *_: pytest.fail("malformed current result may not retry"))
    with pytest.raises(ConfigFileTrustError):
        bridge.settings_policy_view(_config())


def test_matching_but_unknown_posture_is_rejected(monkeypatch):
    monkeypatch.setattr(bridge, "known_harness_ids", lambda: ("codex",))
    answer = _answer()
    answer["harness_postures_effective"]["codex"] = "unknown"
    answer["harness_posture_status"][0]["posture"] = "unknown"
    monkeypatch.setattr(bridge, "resolve_optional_guard_config", lambda *a, **k: answer)
    monkeypatch.setattr(bridge, "_legacy", lambda *_: pytest.fail("malformed current result may not retry"))
    with pytest.raises(ConfigFileTrustError):
        bridge.settings_policy_view(_config())


def test_invalid_hand_built_watch_override_uses_legacy_before_dispatch(monkeypatch):
    config = replace(_config(), protection_posture="watch", mode="observe", harness_postures={"codex": "bogus"})
    old = {"harness_postures_effective": {"codex": "bogus"}}
    monkeypatch.setattr(bridge, "_legacy", lambda selected: old if selected is config else pytest.fail("wrong config"))
    monkeypatch.setattr(
        bridge, "resolve_optional_guard_config", lambda *a, **k: pytest.fail("unsupported combined input")
    )
    assert bridge.settings_policy_view(config) is old


def test_combined_oversize_selects_legacy_before_spawn(monkeypatch):
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=Path("/synthetic/runtime"), sha256="a" * 64),
        capabilities=SimpleNamespace(features=(native.GUARD_CONFIG_RESOLVE_FEATURE, bridge.SETTINGS_VIEW_FEATURE)),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status)
    monkeypatch.setattr(native, "_resolve_text", lambda *_: pytest.fail("oversize combined dispatch"))
    assert (
        native.resolve_optional_guard_config(
            "settings_policy_view", {"oversize": "x" * (512 * 1024)}, feature=bridge.SETTINGS_VIEW_FEATURE
        )
        is None
    )


@pytest.mark.parametrize("case", ["previous", "current", "error", "unavailable"])
def test_optional_read_checks_actual_feature_before_spawn_and_never_retries(monkeypatch, case):
    capabilities = (
        (native.GUARD_CONFIG_RESOLVE_FEATURE,)
        if case == "previous"
        else (native.GUARD_CONFIG_RESOLVE_FEATURE, bridge.SETTINGS_VIEW_FEATURE)
    )
    status = SimpleNamespace(
        available=case != "unavailable",
        compatible=True,
        identity=SimpleNamespace(path=Path("/synthetic/runtime"), sha256="a" * 64),
        capabilities=SimpleNamespace(features=capabilities),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status)
    calls = []

    def spawn(text, path, sha, deadline, *, share_failure):
        assert share_failure is True
        calls.append((json.loads(text), path, sha))
        if case == "error":
            raise ConfigFileTrustError("native_guard_config_invalid")
        return _answer()

    monkeypatch.setattr(native, "_resolve_text", spawn)
    if case in {"error", "unavailable"}:
        with pytest.raises(ConfigFileTrustError):
            native.resolve_optional_guard_config("settings_policy_view", {}, feature=bridge.SETTINGS_VIEW_FEATURE)
    else:
        result = native.resolve_optional_guard_config("settings_policy_view", {}, feature=bridge.SETTINGS_VIEW_FEATURE)
        assert result == (None if case == "previous" else _answer())
    assert len(calls) == (1 if case in {"current", "error"} else 0)
    if calls:
        assert calls[0][1] == status.identity.path and calls[0][2] == status.identity.sha256


def test_optional_concurrent_invalid_dispatch_is_shared_not_retried(monkeypatch):
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=Path("/synthetic/optional-flight"), sha256="9" * 64),
        capabilities=SimpleNamespace(features=(native.GUARD_CONFIG_RESOLVE_FEATURE, bridge.SETTINGS_VIEW_FEATURE)),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status)
    leader_started = threading.Event()
    waiter_joined = threading.Event()
    calls = []
    original_flight = native._Flight

    class ObserveWait:
        def __init__(self):
            self.event = threading.Event()

        def wait(self, timeout):
            waiter_joined.set()
            return self.event.wait(timeout)

        def set(self):
            self.event.set()

    def flight():
        current = original_flight()
        current.done = ObserveWait()
        return current

    def failed_dispatch(*_args):
        calls.append("native")
        leader_started.set()
        assert waiter_joined.wait(2), "waiter must have joined the same flight"
        raise ConfigFileTrustError("native_guard_config_invalid")

    monkeypatch.setattr(native, "_Flight", flight)
    monkeypatch.setattr(native, "_spawn_resolve", failed_dispatch)

    def read():
        with pytest.raises(ConfigFileTrustError, match="native_guard_config_invalid"):
            native.resolve_optional_guard_config(
                "settings_policy_view", {"fixture": "flight"}, feature=bridge.SETTINGS_VIEW_FEATURE
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        leader = pool.submit(read)
        assert leader_started.wait(2)
        waiter = pool.submit(read)
        leader.result(timeout=4)
        waiter.result(timeout=4)
    assert calls == ["native"]

    # Not a persistent failure cache: a subsequent independent request can
    # observe a repaired runtime, and required reads retain their old retry policy.
    monkeypatch.setattr(native, "_spawn_resolve", lambda *_: _answer())
    assert (
        native.resolve_optional_guard_config(
            "settings_policy_view", {"fixture": "flight"}, feature=bridge.SETTINGS_VIEW_FEATURE
        )
        == _answer()
    )


def exercise_real_settings_view(tmp_path, monkeypatch, *, current):
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity is not None
    assert status.capabilities is not None
    assert native.GUARD_CONFIG_RESOLVE_FEATURE in status.capabilities.features
    assert (bridge.SETTINGS_VIEW_FEATURE in status.capabilities.features) == current
    base = GuardConfig(guard_home=tmp_path / "guard", workspace=None)
    cases = [
        base,
        replace(
            base,
            protection_posture="watch",
            mode="observe",
            harness_postures={"codex": "protected", "cursor": "watch"},
            harness_watch_entered_at={"cursor": "2026-07-01T00:00:00Z"},
        ),
        replace(
            base,
            protection_posture="protected",
            protection_posture_explicit=True,
            managed_locked_settings=("security_level",),
            risk_actions={"network_egress": "block"},
            harness_postures={"codex": "extra_careful"},
        ),
        replace(
            base,
            harness_postures={"unknown": "watch", "codex": "protected"},
            harness_watch_entered_at={"unknown": "stale", "codex": "old"},
        ),
    ]
    calls = []
    real = native._spawn_resolve

    def observe(text, path, deadline):
        calls.append(json.loads(text)["op"])
        return real(text, path, deadline)

    monkeypatch.setattr(native, "_spawn_resolve", observe)
    for config in cases:
        with native._MEMO_LOCK:
            native._RESOLVE_MEMO.clear()
        expected = bridge._legacy(config)
        assert calls[-2:] == ["harness_postures", "risk_actions"]
        calls.clear()
        with native._MEMO_LOCK:
            native._RESOLVE_MEMO.clear()
        actual = bridge.settings_policy_view(config)
        assert actual == expected
        assert list(actual["harness_postures_effective"]) == list(expected["harness_postures_effective"])
        assert calls == (["settings_policy_view"] if current else ["harness_postures", "risk_actions"])
        calls.clear()

    # Hand-built values cannot enter via the validated native config loader,
    # but the existing display route accepted this value; retain its result.
    invalid = replace(base, protection_posture="watch", mode="observe", harness_postures={"codex": "bogus"})
    with native._MEMO_LOCK:
        native._RESOLVE_MEMO.clear()
    expected = bridge._legacy(invalid)
    effective = expected["harness_postures_effective"]
    assert isinstance(effective, dict) and effective["codex"] == "bogus"
    calls.clear()
    with native._MEMO_LOCK:
        native._RESOLVE_MEMO.clear()
    assert bridge.settings_policy_view(invalid) == expected
    assert calls == ["harness_postures", "risk_actions"]


def test_real_current_settings_view(native_hook_force, tmp_path, monkeypatch):
    exercise_real_settings_view(tmp_path, monkeypatch, current=True)


@pytest.mark.parametrize("case", ["baseline", "watch", "managed-custom"])
def test_cli_explain_preserves_standalone_risks_when_dashboard_view_is_invalid(
    native_hook_force, tmp_path, monkeypatch, case
):
    from codex_plugin_scanner.guard.cli.commands_support_runtime_policy import _guard_settings_explain_payload
    from codex_plugin_scanner.guard.harness_posture import harness_posture_summary

    config = GuardConfig(guard_home=tmp_path / "guard", workspace=None)
    if case == "watch":
        config = replace(config, protection_posture="watch", mode="observe", harness_postures={"codex": "protected"})
    elif case == "managed-custom":
        config = replace(
            config,
            protection_posture="protected",
            protection_posture_explicit=True,
            security_level="custom",
            managed_locked_settings=("security_level",),
            risk_actions={"network_egress": "block"},
            harness_risk_actions={"codex": {"network_egress": "allow"}},
            harness_postures={"codex": "extra_careful"},
        )
    expected = bridge._legacy(config)["risk_actions"]
    summary = harness_posture_summary(config)
    calls = []

    def malformed(op, fields, *, feature):
        calls.append(op)
        # Display rows alone are malformed; the standalone risk and posture reads still work.
        return {
            "baseline": config.protection_posture,
            "risk_actions": expected,
            "harness_postures_effective": {},
            "harness_posture_status": [],
            "harness_postures_locked": False,
        }

    monkeypatch.setattr(bridge, "resolve_optional_guard_config", malformed)
    with pytest.raises(ConfigFileTrustError):
        bridge.settings_policy_view(config)
    assert calls == ["settings_policy_view"]

    actual = _guard_settings_explain_payload(config)
    assert actual["effective_risk_actions"] == expected
    assert actual["protection_posture"] == config.protection_posture
    assert all(actual[key] == value for key, value in summary.items())
    assert calls == ["settings_policy_view"], "explanation must not retry the combined view"
