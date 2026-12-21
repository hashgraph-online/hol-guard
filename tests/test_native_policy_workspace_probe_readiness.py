"""Registration and admission probes for pending workspace policy."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_execution
from codex_plugin_scanner.guard import native_policy_snapshot_workspace_readiness as readiness
from codex_plugin_scanner.guard.hook_review import hook_worker as worker_module
from codex_plugin_scanner.guard.hook_review import hook_worker_readiness as hook_readiness
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_reconcile import reconcile_policy_inputs

from .test_native_policy_workspace_pending_readiness import (
    _binding_reply,
    _covered,
    _overlay,
    _published,
    _subdirectory_worker,
)

pytestmark = pytest.mark.usefixtures("simulated_native_posture_transport")


def _coverage_hint(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    now = 1_000_000_000
    monkeypatch.setattr(readiness.time, "time_ns", lambda: now)
    return {
        "workspace": str(workspace),
        "observed_at_unix_ns": now,
        "expires_at_unix_ns": now + 150_000_000,
        "binding": {**_binding_reply(workspace), "registration": "defer_until_probed"},
    }


@pytest.mark.parametrize(
    "kind",
    [
        "covered",
        "unproven",
        "stale",
        "future",
        "different_workspace",
        "malformed",
        "partial_watch",
        "overlong",
        "old",
        "retain_hint",
        "publish",
    ],
)
def test_native_registration_probe_is_bounded_and_separate_from_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    workspace = existing / "candidate"
    workspace.mkdir()
    now = 1_000_000_000
    monkeypatch.setattr(readiness.time, "time_ns", lambda: now)
    hint = {**_binding_reply(workspace), "registration": "defer_until_probed"}
    registration_probe = {
        "workspace": str(existing if kind == "different_workspace" else workspace),
        "observed_at_unix_ns": {
            "stale": now - 150_000_000,
            "future": now + 1,
        }.get(kind, now),
        "expires_at_unix_ns": now if kind == "stale" else now + 150_000_000,
        "binding": {
            "unproven": {**hint, "registration": "publish", "snapshot": False, "ancestor_prefix_bytes": []},
            "retain_hint": _binding_reply(workspace),
            "publish": {**hint, "registration": "publish"},
            "malformed": {**hint, "ancestor_prefix_bytes": [0]},
            "partial_watch": {**hint, "watch_absent": [str(workspace / ".hol-guard.toml")]},
        }.get(kind, hint),
    }
    if kind == "overlong":
        registration_probe["expires_at_unix_ns"] = now + 150_000_001
    if kind == "old":
        registration_probe.pop("binding")
        registration_probe.pop("expires_at_unix_ns")
        registration_probe["reuse_with"] = ["acknowledged_snapshot"]
    observed: list[Path] = []

    def probe(_publisher: NativePolicySnapshotPublisher, candidate: Path, _deadline: float | None) -> object:
        observed.append(candidate)
        return False

    monkeypatch.setattr(readiness, "_workspace_overlay_readiness", probe)
    try:
        assert publisher.register_workspace(workspace, registration_probe=registration_probe)
        assert observed == ([] if kind in {"covered", "unproven", "publish"} else [workspace])
        assert (workspace in publisher._deferred_workspace_paths) is (kind == "covered")

        if kind == "covered":
            _overlay(workspace)
            assert not publisher.workspace_admissible_without_overlay(workspace)
            assert observed == [workspace]
            assert workspace not in publisher._deferred_workspace_paths
            assert publisher._publish_event.is_set()
    finally:
        publisher.close()


@pytest.mark.parametrize("admission_covered", [False, True])
def test_registration_hints_require_an_admission_probe_before_timeout_reuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, admission_covered: bool
) -> None:
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    workspace = existing / "candidate"
    workspace.mkdir()
    registration_probe = _coverage_hint(workspace, monkeypatch)
    if not admission_covered:
        _overlay(workspace)
    answers = iter([_covered(workspace) if admission_covered else None, None])
    monkeypatch.setattr(readiness, "_workspace_overlay_readiness", lambda *_args: next(answers))
    try:
        assert publisher.register_workspace(workspace, registration_probe=registration_probe)
        assert workspace in publisher._deferred_workspace_paths
        assert publisher.current_covered_workspace_binding(workspace) is None
        assert publisher.current_covered_workspace_binding(workspace, established_only=True) is None
        if admission_covered:
            publisher._input_fingerprint = publisher._current_input_fingerprint()
        assert publisher.workspace_admissible_without_overlay(workspace) is admission_covered

        if admission_covered:
            binding = publisher.current_covered_workspace_binding(workspace)
            assert binding is not None
            assert publisher.current_covered_workspace_binding(workspace, established_only=True) == binding
            publisher._input_fingerprint = publisher._current_input_fingerprint()
            assert publisher.workspace_admissible_without_overlay(workspace)
        else:
            assert workspace not in publisher._deferred_workspace_paths
            assert publisher.workspace_policy_pending(workspace)
            assert publisher._publish_event.is_set()
    finally:
        publisher.close()


@pytest.mark.parametrize("bad_frame", [False, True], ids=["timeout", "wrong_schema"])
def test_overlay_transport_distinguishes_bad_response_from_no_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_frame: bool
) -> None:
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    workspace = existing / "candidate"
    workspace.mkdir()
    registration_probe = _coverage_hint(workspace, monkeypatch)
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=tmp_path / "unused"),
        capabilities=SimpleNamespace(features=("resident-protocol-v2", "hook-workspace-overlay-readiness-v1")),
    )
    monkeypatch.setattr(readiness, "ensure_resident_prerequisite", lambda *_a, **_k: True)
    monkeypatch.setattr(readiness, "native_runtime_status", lambda **_kwargs: status)
    calls = 0

    def transport(*, payload: bytes, **_kwargs: object) -> bytes | None:
        nonlocal calls
        calls += 1
        frame = json.loads(payload)
        assert frame["operation"] == "hook_workspace_overlay_readiness"
        assert frame["request"]["workspace"] == str(workspace)
        if calls == 2 and not bad_frame:
            return None
        return json.dumps(
            {
                "schema": "guard-unexpected-result.v1" if calls == 2 else readiness._RESULT_SCHEMA,
                "status": "ok",
                "request_id": frame["request"]["request_id"],
                "binding": _binding_reply(workspace),
            }
        ).encode("utf-8")

    monkeypatch.setattr(native_execution, "native_resident_client_request", transport)
    try:
        assert publisher.register_workspace(workspace, registration_probe=registration_probe)
        publisher._input_fingerprint = publisher._current_input_fingerprint()
        assert publisher.workspace_admissible_without_overlay(workspace)
        assert isinstance(publisher._deferred_workspace_readiness[workspace], readiness._MonitoredReadiness)
        publisher._publish_event.clear()
        assert publisher.workspace_admissible_without_overlay(workspace) is not bad_frame
        assert calls == 2
        assert (workspace in publisher._deferred_workspace_paths) is not bad_frame
        assert publisher.workspace_policy_pending(workspace)
        assert publisher._publish_event.is_set() is bad_frame
    finally:
        publisher.close()


def test_timed_hook_rechecks_a_monitored_workspace_before_reusing_its_ack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    workspace = existing / "candidate"
    workspace.mkdir()
    registration_probe = _coverage_hint(workspace, monkeypatch)

    def probe(_publisher, candidate, _deadline):
        return frozenset() if (candidate / ".hol-guard.toml").exists() else _covered(workspace)

    def converge(_deadline, observe, *, binding_ready, binding_after_loss, runtime_status, cold_start):
        assert runtime_status is not None
        assert cold_start is False
        assert not binding_after_loss()
        observed = observe({"action": "begin"})
        assert observed["workspace_preparation"]["overlay_pending"] is True
        assert not binding_ready()
        publisher._publish_once()
        assert binding_ready()
        return "acknowledged"

    monkeypatch.setattr(readiness, "_workspace_overlay_readiness", probe)
    monkeypatch.setattr(hook_readiness, "converge_direct_workspace", converge)
    monkeypatch.setattr(publisher, "start", lambda: None)
    try:
        assert publisher.register_workspace(workspace, registration_probe=registration_probe)
        publisher._input_fingerprint = publisher._current_input_fingerprint()
        assert publisher.workspace_admissible_without_overlay(workspace)
        stale_binding = publisher.current_covered_workspace_binding(workspace, established_only=True)
        assert stale_binding is not None
        _overlay(workspace)
        assert publisher.current_covered_workspace_binding(workspace, established_only=True) == stale_binding

        worker = SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher)
        now = time.monotonic()
        binding = hook_readiness.prepare_workspace_policy(worker, workspace, now=now, deadline=now + 2.0)

        assert binding is not None
        assert binding["generation"] > stale_binding["generation"]
        assert not publisher.workspace_policy_pending(workspace)
    finally:
        publisher.close()


@pytest.mark.parametrize("monitored_before_admission", [False, True])
def test_overlay_baseline_changes_invalidate_the_hint_timeout_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, monitored_before_admission: bool
) -> None:
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    workspace = existing / "candidate"
    workspace.mkdir()
    registration_probe = _coverage_hint(workspace, monkeypatch)
    answers = iter([_covered(workspace), None])
    monkeypatch.setattr(readiness, "_workspace_overlay_readiness", lambda *_args: next(answers))
    try:
        assert publisher.register_workspace(workspace, registration_probe=registration_probe)
        if monitored_before_admission:
            publisher._input_fingerprint = publisher._current_input_fingerprint()

        assert publisher.workspace_admissible_without_overlay(workspace)
        assert (publisher.current_covered_workspace_binding(workspace) is not None) is monitored_before_admission

        _overlay(workspace)
        publisher._input_fingerprint = publisher._current_input_fingerprint()
        assert publisher.current_covered_workspace_binding(workspace) is None
        assert not publisher.workspace_admissible_without_overlay(workspace)
        assert publisher._publish_event.is_set()
    finally:
        publisher.close()


@pytest.mark.parametrize("fresh_coverage", [True, False])
def test_direct_binding_rechecks_coverage_before_the_first_overlay_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fresh_coverage: bool
) -> None:
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    workspace = existing / "candidate"
    workspace.mkdir()
    registration_probe = _coverage_hint(workspace, monkeypatch)
    answers = iter([_covered(workspace), _covered(workspace) if fresh_coverage else frozenset()])
    monkeypatch.setattr(readiness, "_workspace_overlay_readiness", lambda *_args: next(answers))
    try:
        assert publisher.register_workspace(workspace, registration_probe=registration_probe)
        assert publisher._input_fingerprint is None
        assert publisher.workspace_admissible_without_overlay(workspace)
        assert publisher.current_covered_workspace_binding(workspace) is None
        if not fresh_coverage:
            _overlay(workspace)

        binding = publisher.current_covered_workspace_binding(workspace, probe_deadline=time.monotonic() + 1.0)
        assert binding == (publisher.current_snapshot_binding() if fresh_coverage else None)
        assert publisher.current_covered_workspace_binding(workspace) is None
    finally:
        publisher.close()


@pytest.mark.parametrize("overlay_added", [False, True])
def test_direct_binding_rechecks_proof_committed_during_a_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overlay_added: bool
) -> None:
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    workspace = existing / "candidate"
    workspace.mkdir()
    registration_probe = _coverage_hint(workspace, monkeypatch)
    overlapping = False

    def probe(*_args: object) -> object:
        nonlocal overlapping
        if overlapping:
            return _covered(workspace)
        overlapping = True
        assert publisher.workspace_admissible_without_overlay(workspace)
        if overlay_added:
            _overlay(workspace)
            return frozenset()
        return None

    monkeypatch.setattr(readiness, "_workspace_overlay_readiness", probe)
    try:
        assert publisher.register_workspace(workspace, registration_probe=registration_probe)
        publisher._input_fingerprint = publisher._current_input_fingerprint()
        assert publisher.current_covered_workspace_binding(workspace) is None
        binding = publisher.current_covered_workspace_binding(workspace, probe_deadline=time.monotonic() + 1.0)
        expected = None if overlay_added else publisher.current_snapshot_binding()
        assert binding == expected
        assert publisher.current_covered_workspace_binding(workspace) == expected
        assert publisher.current_covered_workspace_binding(workspace, established_only=True) == expected
        assert (workspace in publisher._deferred_workspace_paths) is not overlay_added
    finally:
        publisher.close()


def test_expired_hook_deadline_skips_overlay_probes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    publisher, worker, existing = _subdirectory_worker(tmp_path, monkeypatch)
    nested = existing / "src"
    nested.mkdir()

    def unexpected_probe(**_kwargs: object) -> None:
        pytest.fail("an expired hook must not start an overlay probe")

    monkeypatch.setattr(readiness, "_resident_request", unexpected_probe)
    try:
        assert worker.prepare_workspace_policy(nested, deadline=time.monotonic() - 1.0) is None
        assert not publisher.workspace_policy_pending(nested)
    finally:
        publisher.close()


@pytest.mark.parametrize("sample_overlay", [False, True])
def test_registration_probe_cannot_bridge_an_unsampled_overlay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sample_overlay: bool
) -> None:
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    nested = existing / "src"
    nested.mkdir()
    answers = iter([_covered(nested), None])
    monkeypatch.setattr(readiness, "_workspace_overlay_readiness", lambda *_a: next(answers))
    try:
        assert publisher.register_workspace(nested)
        _overlay(nested)
        if sample_overlay:
            publisher._input_fingerprint = publisher._current_input_fingerprint()
        publisher._publish_event.clear()
        assert publisher.current_covered_workspace_binding(nested) is None
        assert not publisher.workspace_admissible_without_overlay(nested)
        assert publisher.workspace_policy_pending(nested)
        assert publisher._publish_event.is_set()
    finally:
        publisher.close()


def test_deferred_subdirectory_whose_probe_misses_its_budget_keeps_its_proven_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A loaded resident can answer the hook's overlay probe past its budget.
    # That proves nothing about the directory, which the watcher and admission probe
    # found file-less; the hook keeps that answer and the current ACK instead
    # of waiting out its deadline for a publish of its own.
    publisher, resident, existing = _published(tmp_path, monkeypatch)
    monkeypatch.setattr(publisher, "start", lambda: None)
    monkeypatch.setattr(worker_module, "get_native_policy_snapshot_publisher", lambda store: publisher)
    worker = worker_module.HookWorker(store=publisher.store, wait_for_native_policy=False)
    nested = existing / "src"
    nested.mkdir()
    calls: list[object] = []

    def later_probes_miss(*_args: object, **_kwargs: object) -> object:
        # Fixed results keep the deferred state independent of how fast the
        # resident answers on this host.
        result = _covered(nested) if len(calls) < 2 else None
        calls.append(result)
        return result

    try:
        assert publisher.wait_until_ready(time.monotonic() + 5.0, workspace=existing)
        publishes = resident.pushes
        assert publishes > 0
        monkeypatch.setattr(readiness, "_workspace_overlay_readiness", later_probes_miss)
        assert publisher.register_workspace(nested)
        # Drive the watcher synchronously. Starting a second publisher cycle
        # provisions the verifier and can publish independently of the probe.
        reconcile_policy_inputs(publisher)
        assert publisher.workspace_admissible_without_overlay(nested)
        assert isinstance(publisher._deferred_workspace_readiness[nested], readiness._MonitoredReadiness)
        publisher._publish_event.clear()
        for _ in range(3):
            started = time.monotonic()
            snapshot = worker.prepare_workspace_policy(nested, deadline=time.monotonic() + 3.0)
            assert snapshot is not None, "the hook keeps the ACK that already covers its workspace"
            assert time.monotonic() - started < 1.0, "a missed probe must not wait for a publish"
            assert not publisher._publish_event.is_set()
            assert publisher._renewal_after_generation is None
        assert calls[0] == _covered(nested)
        assert set(calls[2:]) == {None}
        with publisher._condition:
            assert nested in publisher._deferred_workspace_paths
        assert resident.pushes == publishes, "a missed probe must not force a publish"
    finally:
        publisher.close()


def test_deferred_subdirectory_that_gains_an_overlay_after_a_missed_probe_waits_for_its_ack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A missed probe keeps the last proven answer only until a probe answers.
    # An answer that the directory now has an overlay still drops the old
    # answer, so the hook waits for the ACK that compiles the overlay.
    publisher, _resident, existing = _published(tmp_path, monkeypatch)
    monkeypatch.setattr(worker_module, "get_native_policy_snapshot_publisher", lambda store: publisher)
    nested = existing / "src"
    nested.mkdir()
    answers = iter([_covered(nested), _covered(nested), None, frozenset()])
    monkeypatch.setattr(readiness, "_workspace_overlay_readiness", lambda *_a, **_k: next(answers, frozenset()))

    assert publisher.register_workspace(nested)
    publisher._input_fingerprint = publisher._current_input_fingerprint()
    assert publisher.workspace_admissible_without_overlay(nested)
    with publisher._condition:
        assert nested in publisher._deferred_workspace_paths
    assert publisher.workspace_admissible_without_overlay(nested, deadline=time.monotonic() + 1.0)
    assert not publisher.workspace_admissible_without_overlay(nested, deadline=time.monotonic() + 1.0)
    with publisher._condition:
        assert nested not in publisher._deferred_workspace_paths
        assert nested not in publisher._deferred_workspace_readiness
    assert publisher._publish_event.is_set(), "the overlay must queue its own publish"
    publisher.close()
