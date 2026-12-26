"""Watch keeps its acknowledged snapshot while hook traffic republishes it."""

from __future__ import annotations

from pathlib import Path

import pytest

import codex_plugin_scanner.guard.native_policy_snapshot_publisher as publisher_module
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_codec import _digest_v3
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_harness_postures import PostureCommitBusyError
from codex_plugin_scanner.guard.store import GuardStore

from .native_policy_snapshot_test_fixtures import _DeterministicClock, _status

pytestmark = pytest.mark.usefixtures("simulated_native_posture_transport")


def _publisher(tmp_path: Path, clock: _DeterministicClock) -> NativePolicySnapshotPublisher:
    return NativePolicySnapshotPublisher(
        store=GuardStore(tmp_path / "guard-home"),
        client_request=lambda **_kwargs: b"unused",
        poll_interval_seconds=0.05,
        wall_clock=clock.wall_time,
        monotonic_clock=clock.monotonic_time,
    )


def _ready_snapshot(clock: _DeterministicClock, mode: str) -> dict[str, object]:
    return {
        "mode": mode,
        "generation": 7,
        "config_digest": "a" * 64,
        "policy_digest": "b" * 64,
        "expires_at_ms": int(clock.wall * 1_000) + 60_000,
    }


def test_watch_command_control_churn_keeps_the_acknowledged_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    policy = {"mode": "observe", "blocked_capabilities": ["network"]}
    policy_digest = _digest_v3({"blocked_capabilities": ["network"]})
    previous_extensions = _digest_v3({"revision": 1})
    publisher._published_policy_fingerprint = (policy_digest, "observe", previous_extensions)
    publisher._observed_policy_fingerprint = publisher._published_policy_fingerprint
    publisher._snapshot = _ready_snapshot(clock, "observe")
    publisher._acked = True
    monkeypatch.setattr(publisher, "_compiled_effective_policy", lambda **_: (policy, None))
    monkeypatch.setattr(publisher, "_compiled_command_extensions", lambda: {"revision": 2})
    try:
        assert publisher.is_ready()
        epoch = publisher._epoch
        assert publisher._policy_input_changed({str(publisher.guard_home / "guard.db-wal")})
        assert publisher._observe_extension_refresh is True
        assert publisher.is_ready()
        assert publisher.current_snapshot_binding() is not None
        publisher._republish_preserving_watch()
        assert publisher.is_ready()
        assert publisher._epoch == epoch
        assert publisher._renewal_after_generation == 7
    finally:
        publisher.close()


def test_protected_command_control_churn_still_withdraws_readiness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    policy = {"mode": "enforce", "blocked_capabilities": ["network"]}
    policy_digest = _digest_v3({"blocked_capabilities": ["network"]})
    publisher._published_policy_fingerprint = (policy_digest, "enforce", _digest_v3({"revision": 1}))
    publisher._observed_policy_fingerprint = publisher._published_policy_fingerprint
    publisher._snapshot = _ready_snapshot(clock, "enforce")
    publisher._acked = True
    monkeypatch.setattr(publisher, "_compiled_effective_policy", lambda **_: (policy, None))
    monkeypatch.setattr(publisher, "_compiled_command_extensions", lambda: {"revision": 2})
    try:
        assert publisher._policy_input_changed({str(publisher.guard_home / "guard.db-wal")})
        assert publisher._observe_extension_refresh is False
        assert not publisher.is_ready()
        assert publisher.current_snapshot_binding() is None
    finally:
        publisher.close()


@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_publish_command_control_race_follows_posture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    publisher._retry_not_before_monotonic = clock.monotonic - 1.0
    # This test supplies a synthetic ACK. Keep the origin read on the same
    # fixture boundary so it cannot start a live resident with its own generation.
    monkeypatch.setattr(publisher.store, "get_hook_approval_center_origin", lambda: None)
    # The local CLI revision and the block-rule probe are native store reads;
    # answering them here keeps those calls from creating native state files
    # the resident check counts.
    monkeypatch.setattr(publisher.store, "read_local_cli_revision", lambda: 0)
    monkeypatch.setattr(publisher.store, "has_local_cli_block_rules", lambda: False)
    publisher._compiled_watch_ends = (None, {})
    monkeypatch.setattr(
        publisher,
        "_publication_context",
        lambda **_: (_status().identity, None, b"key", {}, {"revision": 1}, lambda **_kwargs: b"unused"),
    )
    monkeypatch.setattr(publisher, "_compiled_command_extensions", lambda: {"revision": 2})
    monkeypatch.setattr(
        publisher_module,
        "_publish_snapshot_v3",
        lambda **_kwargs: (_ready_snapshot(clock, mode), 7),
    )
    try:
        publisher._publish_once()
        if mode == "observe":
            assert publisher.is_ready(), publisher.last_error
            binding = publisher.current_snapshot_binding()
            assert binding is not None
            assert binding["mode"] == "observe"
            return
        assert publisher.last_error == "native_command_control_binding_changed"
        assert not publisher.is_ready()
    finally:
        publisher.close()


def test_watch_publish_survives_resident_file_churn_for_the_acknowledged_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    publisher._retry_not_before_monotonic = clock.monotonic - 1.0
    before = (("resident-v3-a/generation-00000000000000000007.json", 1, 1),)
    after = (("resident-v3-a/generation-00000000000000000007.json", 2, 1),)
    samples = iter((before, after))
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: ((), next(samples)))
    publisher._compiled_watch_ends = (None, {})
    monkeypatch.setattr(
        publisher,
        "_publication_context",
        lambda **_: (_status().identity, None, b"key", {}, {}, lambda **_kwargs: b"unused"),
    )
    monkeypatch.setattr(publisher, "_compiled_command_extensions", lambda: {})
    monkeypatch.setattr(
        publisher_module,
        "_publish_snapshot_v3",
        lambda **_kwargs: (_ready_snapshot(clock, "observe"), 7),
    )

    # The real writer reads the mode from its authenticated ACK. This fixture
    # has only an in-memory ACK, so assert the complete handoff here. Rust's
    # preserves_watch_only_for_the_same_paths_and_ack_generation tests the rule.
    receipts = []

    def commit(_path, _home, *, generation, policy_digest, postures, resident_confirmation, **_kwargs):
        assert generation == 7 and policy_digest == "b" * 64
        receipts.append(resident_confirmation)
        return postures

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_policy_snapshot_publication.commit_native_harness_postures", commit
    )
    try:
        publisher._publish_once()
        assert len(receipts) == 1
        assert receipts[0]["before"] == before
        assert receipts[0]["observed"] == after
        assert receipts[0]["resident_generation"] == 7
        assert publisher.is_ready(), publisher.last_error
        binding = publisher.current_snapshot_binding()
        assert binding is not None
        assert binding["mode"] == "observe"
    finally:
        publisher.close()


def test_protected_publish_still_rejects_resident_file_churn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    publisher._snapshot = _ready_snapshot(clock, "enforce")
    publisher._acked = True
    publisher._retry_not_before_monotonic = clock.monotonic - 1.0
    before = (("resident-v3-a/generation-00000000000000000007.json", 1, 1),)
    after = (("resident-v3-a/generation-00000000000000000007.json", 2, 1),)
    samples = iter((before, after))
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: ((), next(samples)))
    publisher._compiled_watch_ends = (None, {})
    monkeypatch.setattr(
        publisher,
        "_publication_context",
        lambda **_: (_status().identity, None, b"key", {}, {}, lambda **_kwargs: b"unused"),
    )
    monkeypatch.setattr(publisher, "_compiled_command_extensions", lambda: {})
    monkeypatch.setattr(
        publisher_module,
        "_publish_snapshot_v3",
        lambda **_kwargs: (_ready_snapshot(clock, "enforce"), 7),
    )
    try:
        publisher._publish_once()
        assert publisher.last_error == "native_policy_snapshot_resident_changed"
        assert not publisher.is_ready()
    finally:
        publisher.close()


def test_resident_mtime_churn_keeps_watch_when_policy_inputs_are_unchanged(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    publisher._snapshot = _ready_snapshot(clock, "observe")
    publisher._acked = True
    generation = "resident-v3-a/generation-00000000000000000007.json"
    publisher._input_fingerprint = ((), ((generation, 1, 1),))
    try:
        epoch = publisher._epoch
        publisher._accept_resident_fingerprint(((), ((generation, 2, 1),)))
        assert publisher.is_ready()
        assert publisher._epoch == epoch
        assert publisher._renewal_after_generation == 7
    finally:
        publisher.close()


def test_resident_heartbeat_does_not_revoke_unchanged_protected_policy(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    publisher._snapshot = _ready_snapshot(clock, "enforce")
    publisher._acked = True
    generation = "resident-v3-a/generation-00000000000000000007.json"
    publisher._input_fingerprint = ((), ((generation, 1, 1),))
    try:
        epoch = publisher._epoch
        publisher._accept_resident_fingerprint(((), ((generation, 2, 1),)))
        assert publisher.is_ready()
        assert publisher.current_snapshot_binding()["generation"] == 7
        assert publisher._epoch == epoch
    finally:
        publisher.close()


def test_new_resident_revokes_protected_policy_binding(tmp_path: Path) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    publisher._snapshot = _ready_snapshot(clock, "enforce")
    publisher._acked = True
    publisher._input_fingerprint = ((), (("resident-v3-a/generation-00000000000000000007.json", 1, 1),))
    try:
        publisher._accept_resident_fingerprint(((), (("resident-v3-a/generation-00000000000000000008.json", 2, 1),)))
        assert not publisher.is_ready()
        assert publisher.current_snapshot_binding() is None
    finally:
        publisher.close()


def test_resident_mtime_churn_withdraws_watch_when_policy_moves_to_enforce(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    publisher._snapshot = _ready_snapshot(clock, "observe")
    publisher._acked = True
    config_path = str(publisher.guard_home / "config.toml")
    generation = "resident-v3-a/generation-00000000000000000007.json"
    publisher._input_fingerprint = (((config_path, (1, 1, 1, 1)),), ((generation, 1, 1),))
    monkeypatch.setattr(
        publisher,
        "_compiled_effective_policy",
        lambda **_: ({"mode": "enforce", "blocked_capabilities": ["network"]}, None),
    )
    monkeypatch.setattr(publisher, "_compiled_command_extensions", lambda: {"revision": 1})
    try:
        publisher._accept_resident_fingerprint(
            (((config_path, (2, 1, 1, 1)),), ((generation, 2, 1),)),
        )
        assert not publisher.is_ready()
        assert publisher.current_snapshot_binding() is None
    finally:
        publisher.close()


@pytest.mark.parametrize(
    ("failure", "republish", "expected_renewals"),
    [
        # The disk record no longer matches the acknowledged generation, so the
        # same generation can never be committed.
        (NativePolicySnapshotError("native_policy_snapshot_posture_commit_failed"), False, [None, 7]),
        # Resident files moved before the retry, which asks for a new publish.
        (NativePolicySnapshotError("native_policy_snapshot_posture_commit_failed"), True, [None, 7]),
        # Another process held the lock: the same generation can commit later.
        (PostureCommitBusyError("native_policy_snapshot_posture_commit_failed"), False, [None, None]),
        # The resident moved: the policy itself is still current.
        (NativePolicySnapshotError("native_policy_snapshot_resident_changed"), False, [None, None]),
    ],
)
def test_a_refused_posture_commit_retries_with_a_later_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: NativePolicySnapshotError,
    republish: bool,
    expected_renewals: list[int | None],
) -> None:
    clock = _DeterministicClock()
    publisher = _publisher(tmp_path, clock)
    monkeypatch.setattr(publisher.store, "get_hook_approval_center_origin", lambda: None)
    monkeypatch.setattr(publisher.store, "read_local_cli_revision", lambda: 0)
    monkeypatch.setattr(publisher.store, "has_local_cli_block_rules", lambda: False)
    monkeypatch.setattr(publisher, "_plan_worker_retry", lambda _error: None)
    monkeypatch.setattr(publisher, "_current_input_fingerprint", lambda: ((), ()))
    publisher._compiled_watch_ends = (None, {})
    monkeypatch.setattr(
        publisher,
        "_publication_context",
        lambda **_: (_status().identity, None, b"key", {}, {}, lambda **_kwargs: b"unused"),
    )
    monkeypatch.setattr(publisher, "_compiled_command_extensions", lambda: {})
    renewals: list[int | None] = []

    def publish(*, renew_after_generation: int | None = None, **_kwargs: object) -> tuple[dict[str, object], int]:
        renewals.append(renew_after_generation)
        # An unchanged policy keeps its generation until a renewal is asked for.
        return {**_ready_snapshot(clock, "enforce"), "generation": (renew_after_generation or 6) + 1}, 7

    def commit(_path: object, _home: object, *, postures: dict[str, str], **_kwargs: object) -> dict[str, str]:
        if len(renewals) == 1:
            raise failure
        return postures

    monkeypatch.setattr(publisher_module, "_publish_snapshot_v3", publish)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_policy_snapshot_publication.commit_native_harness_postures", commit
    )
    try:
        publisher._publish_once()
        assert publisher.last_error == str(failure)
        assert not publisher.is_ready()
        if republish:
            publisher.request_publish()
        publisher._retry_not_before_monotonic = clock.monotonic - 1.0
        publisher._publish_once()
        assert renewals == expected_renewals
        assert publisher.is_ready(), publisher.last_error
        assert publisher._renewal_after_generation is None
        assert publisher._refused_posture_generation is None
    finally:
        publisher.close()
