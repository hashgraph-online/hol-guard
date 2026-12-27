"""Readiness waits stop on failed publication without accepting policy."""

from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.hook_review.hook_worker_readiness import (
    workspace_readiness_facts,
    workspace_readiness_step,
)
from codex_plugin_scanner.guard.native_policy_snapshot import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.store import GuardStore

_FAILURES = (
    "native_policy_snapshot_native_disabled",
    "native_policy_snapshot_runtime_unavailable",
    "native_policy_snapshot_protocol_unsupported",
    "native_policy_snapshot_integrity_key_unavailable",
    "native_policy_snapshot_ack_mismatch",
    # A runtime and a command catalog from different builds reject every
    # snapshot, so the wait must not spend the publish timeout on each call.
    "native_command_program_binding_mismatch",
)


def test_cold_readiness_keeps_a_pending_overlay_separate_from_the_snapshot_ack(tmp_path: Path) -> None:
    publisher = SimpleNamespace(
        register_workspace=Mock(),
        start=Mock(),
        workspace_policy_pending=lambda _workspace: True,
        workspace_admissible_without_overlay=lambda _workspace, **_: False,
        wait_until_ready=Mock(return_value=False),
        current_snapshot_binding=Mock(return_value={"generation": 1}),
        current_covered_workspace_binding=Mock(return_value=None),
    )
    worker = cast(HookWorker, SimpleNamespace(_publish_native_policy=True, policy_snapshot_publisher=publisher))
    workspace = tmp_path / "workspace"
    deadline = time.monotonic() + 5

    facts = workspace_readiness_step(worker, workspace, {"action": "begin"}, deadline=deadline, include_proof=True)
    assert facts["workspace_preparation"] == {"acknowledged": True, "covered_by_ack": False, "overlay_pending": True}
    assert workspace_readiness_facts(worker, workspace, deadline=deadline, include_proof=True) == {
        "workspace_preparation": {"acknowledged": False, "covered_by_ack": False, "overlay_pending": True}
    }
    assert publisher.register_workspace.call_args.kwargs["deadline"] == deadline
    workspace_readiness_step(
        worker, workspace, {"action": "wait", "wait_ms": 5_000}, deadline=deadline, include_proof=True
    )
    assert publisher.wait_until_ready.call_args.args == (deadline,)
    assert publisher.wait_until_ready.call_args.kwargs["workspace"] == workspace


@pytest.mark.parametrize("reason_code", _FAILURES)
def test_readiness_does_not_wait_after_failed_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason_code: str
) -> None:
    publisher = NativePolicySnapshotPublisher(store=GuardStore(tmp_path / "guard-home"))
    publisher._record_error(reason_code)

    def unexpected_wait(timeout: float) -> None:
        pytest.fail(f"readiness waited after {reason_code}")

    monkeypatch.setattr(publisher._condition, "wait", unexpected_wait)
    assert not publisher.wait_until_ready(time.monotonic() + 1.0)
    assert publisher.current_snapshot_binding() is None


@pytest.mark.parametrize("reason_code", _FAILURES)
def test_readiness_stops_when_publication_fails_during_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason_code: str
) -> None:
    publisher = NativePolicySnapshotPublisher(store=GuardStore(tmp_path / "guard-home"))
    waits = 0

    def report_failure(timeout: float) -> None:
        nonlocal waits
        waits += 1
        if waits > 1:
            pytest.fail(f"readiness resumed waiting after {reason_code}")
        publisher._record_error(reason_code)

    monkeypatch.setattr(publisher._condition, "wait", report_failure)
    assert not publisher.wait_until_ready(time.monotonic() + 1.0)
    assert waits == 1
    assert publisher.current_snapshot_binding() is None


@pytest.mark.parametrize(
    "reason_code", ("native_policy_snapshot_resident_changed", "native_resident_restart_budget_busy")
)
def test_readiness_keeps_waiting_for_transient_resident_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason_code: str
) -> None:
    publisher = NativePolicySnapshotPublisher(store=GuardStore(tmp_path / "guard-home"))
    publisher._record_error(reason_code)

    class WaitingForRecoveryError(Exception):
        pass

    def still_waiting(timeout: float) -> None:
        raise WaitingForRecoveryError

    monkeypatch.setattr(publisher._condition, "wait", still_waiting)
    with pytest.raises(WaitingForRecoveryError):
        publisher.wait_until_ready(time.monotonic() + 1.0)
    assert publisher.current_snapshot_binding() is None
