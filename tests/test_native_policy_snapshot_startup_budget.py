"""Cold publication must not truncate the authenticated resident startup."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_publisher_transport as transport
from codex_plugin_scanner.guard.native_command_control_binding import capture_native_command_control_binding
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_constants import (
    _PUBLISH_STARTUP_TIMEOUT_SECONDS,
    _PUBLISH_TIMEOUT_SECONDS,
    POSTURE_RETIREMENT_FEATURE,
    NativePolicySnapshotError,
)
from codex_plugin_scanner.guard.native_policy_snapshot_policy import GUARD_HOME_SCOPE_FEATURE
from codex_plugin_scanner.guard.native_policy_snapshot_publisher_transport import _publish_snapshot_v3
from codex_plugin_scanner.guard.store import GuardStore

from .native_policy_snapshot_test_fixtures import _ack, _config, _resident_generation_for_home, _status


@pytest.mark.parametrize("cold,replacement", [(True, False), (False, False), (False, True)])
def test_publication_budget_matches_cold_or_warm_resident(tmp_path: Path, cold: bool, replacement: bool) -> None:
    status = _status()
    publisher = SimpleNamespace(
        guard_home=tmp_path / "guard-home",
        _snapshot=None if cold else {"generation": 1},
        _wall_clock=time.time,
        _monotonic_clock=time.monotonic,
    )
    expected = _PUBLISH_STARTUP_TIMEOUT_SECONDS if cold or replacement else _PUBLISH_TIMEOUT_SECONDS
    calls = []

    def client(**kwargs: object) -> bytes:
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        envelope = json.loads(payload)
        assert envelope["deadline_budget_ms"] == int(expected * 1000)
        deadline = kwargs["deadline_monotonic"]
        assert isinstance(deadline, float)
        remaining = deadline - time.monotonic()
        assert expected - 0.5 < remaining <= expected
        calls.append(payload)
        return _ack(payload, guard_home=kwargs.get("guard_home"))

    store = GuardStore(publisher.guard_home)
    authority = NativePolicySnapshotPublisher(store=store, status_provider=_status)
    try:
        # Reading the controls asks the resident, which provisions its verifier
        # from this store's integrity material; publish under the same key.
        controls = authority._compiled_command_extensions()
        master_key = store._policy_integrity_secret_material(create=False)[0]
        assert master_key is not None
        if replacement:
            authority._snapshot = {"generation": 1}
            authority._resident_startup_required = False
            authority._input_fingerprint = ((), (("old-generation.json", 1, 1),))
            authority._accept_resident_fingerprint(((), (("new-generation.json", 1, 1),)))
            assert authority._resident_startup_required
            assert authority._renewal_after_generation is None
            publisher = authority
        elif not cold:
            authority._snapshot = {"generation": 1}
            authority._resident_startup_required = False
            authority.request_publish()
            assert not authority._resident_startup_required
            publisher = authority
    finally:
        authority.close()
    snapshot, generation = _publish_snapshot_v3(
        publisher=publisher,
        identity=status.identity,
        capabilities=status.capabilities,
        config=_config(),
        command_extensions=controls,
        master_key=master_key,
        client=client,
        renew_after_generation=None,
    )
    assert snapshot["generation"] > 0
    assert generation == (_resident_generation_for_home(publisher.guard_home) or 1)
    assert len(calls) == 1


@pytest.mark.parametrize("slow", [False, True])
def test_posture_retirement_carries_startup_budget_through_request_preparation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slow: bool
) -> None:
    status = _status()
    postures = {
        "harness_postures": {"codex": "watch"},
        "harness_watch_ends_at_us": {"codex": 100},
        "watch_ends_at_us": None,
    }
    started = 1.0
    now = started
    elapsed = (_PUBLISH_TIMEOUT_SECONDS + _PUBLISH_STARTUP_TIMEOUT_SECONDS) / 2 if slow else 0.0
    monkeypatch.setattr(transport, "time", SimpleNamespace(monotonic=lambda: now))

    def build_request(*, deadline_monotonic: float, **_kwargs: object) -> dict:
        nonlocal now
        now += elapsed
        assert now < deadline_monotonic == started + _PUBLISH_STARTUP_TIMEOUT_SECONDS
        return {}

    monkeypatch.setattr(transport, "native_policy_snapshot_publish_request_v3", build_request)

    def run_publish(make_head, _relay, **_kwargs):
        with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_runtime_unavailable"):
            make_head(frozenset())
        head, _ = make_head(frozenset({POSTURE_RETIREMENT_FEATURE}))
        settings = json.loads(head.splitlines()[0])
        authority = settings["posture_authority"]
        assert authority["postures"] == postures
        assert authority["startup_build_budget_ms"] == int((_PUBLISH_STARTUP_TIMEOUT_SECONDS - elapsed) * 1_000)
        assert settings["build_budget_ms"] == max(0, int((_PUBLISH_TIMEOUT_SECONDS - elapsed) * 1_000))
        return {}, 1

    monkeypatch.setattr(transport, "_run_publish", run_publish)
    assert _publish_snapshot_v3(
        publisher=SimpleNamespace(guard_home=tmp_path, _snapshot={"generation": 1}, _wall_clock=time.time),
        identity=status.identity,
        capabilities=status.capabilities,
        config=_config(),
        command_extensions=None,
        master_key=b"",
        client=lambda **_kwargs: None,
        renew_after_generation=None,
        posture_authority=postures,
    ) == ({}, 1)


def test_packaged_program_binding_follows_selected_publisher_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = {"program_digest": "1" * 64, "catalog_digest": "2" * 64, "trust_digest": "3" * 64}
    actual_program = "4" * 64
    capabilities = SimpleNamespace(**{**original, "program_digest": actual_program, "rule_digest": "5" * 64})
    feature = transport._PACKAGED_PROGRAM_BINDING_FEATURE

    def build_request(*, command_extensions: dict, **_kwargs: object) -> dict:
        assert command_extensions == original
        return {
            "guard_home": str(tmp_path),
            "command_extensions": capture_native_command_control_binding(command_extensions),
        }

    def run_publish(make_head, _relay, **_kwargs):
        head, _ = make_head(frozenset())
        settings, request = map(json.loads, head.splitlines())
        assert "bind_packaged_program" not in settings
        assert request["scope_contract"]["kind"] == "guard-home"
        assert request["command_extensions"] == {**original, "program_digest": actual_program}

        head, _ = make_head(frozenset({feature, GUARD_HOME_SCOPE_FEATURE}))
        settings, request = map(json.loads, head.splitlines())
        assert settings["bind_packaged_program"] is True
        assert "scope_contract" not in request
        assert request["command_extensions"] == original
        return {}, 1

    monkeypatch.setattr(transport, "native_policy_snapshot_publish_request_v3", build_request)
    monkeypatch.setattr(transport, "_run_publish", run_publish)
    assert _publish_snapshot_v3(
        publisher=SimpleNamespace(guard_home=tmp_path, _snapshot=None, _wall_clock=time.time),
        identity=SimpleNamespace(sha256="6" * 64),
        capabilities=capabilities,
        config=_config(),
        command_extensions=MappingProxyType(original),
        master_key=b"",
        client=lambda **_kwargs: None,
        renew_after_generation=None,
    ) == ({}, 1)


def test_native_resident_observation_keeps_the_post_ack_sample() -> None:
    fallback_paths = (("resident-v3-old", 1, 2),)
    publisher = SimpleNamespace(
        _current_input_fingerprint=lambda: ((), fallback_paths),
        _resident_directory_fingerprint=lambda: (3, 4),
    )
    observation = {"paths": [["resident-v3-ack", 5, 6]], "directory": [7, 8]}
    assert transport.publication_resident_observation(publisher, [observation]) == (
        (("resident-v3-ack", 5, 6),),
        (7, 8),
    )
    assert transport.publication_resident_observation(publisher, []) == (fallback_paths, (3, 4))
