"""The publisher applies timely, correlated native retry receipts."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import native_runtime

from .native_policy_snapshot_test_fixtures import _DeterministicClock
from .test_native_policy_snapshot_resident_recovery import _idle_publisher


@pytest.mark.parametrize(
    ("receipt_error", "use_bundled"),
    [
        ("native_client_timed_out", False),
        ("native_client_connect_failed", False),
        ("native_client_timed_out", True),
    ],
)
def test_worker_failure_uses_only_a_correlated_native_retry_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, receipt_error: str, use_bundled: bool
) -> None:
    clock = _DeterministicClock()
    clock.monotonic = 100.0
    publisher = _idle_publisher(tmp_path, clock)
    code = "native_client_timed_out"
    runtime_path = tmp_path / "hol-guard-runtime"
    feature = "native-policy-snapshot-publication-retry-v1"
    runtime = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=runtime_path),
        capabilities=SimpleNamespace(features=(feature,)),
    )
    older_runtime = SimpleNamespace(**vars(runtime))
    older_runtime.identity = SimpleNamespace(path=tmp_path / "previous-runtime")
    older_runtime.capabilities = SimpleNamespace(features=())
    status = Mock(return_value=older_runtime if use_bundled else runtime)
    bundled = Mock(return_value=runtime)
    run = Mock(
        return_value=json.dumps(
            {
                "error": receipt_error,
                "retry_timing": [1, 0.5, 0.0625],
                "resident_recovery": [0, 0, 1, None],
            }
        )
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", status)
    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", bundled)
    monkeypatch.setattr(native_runtime, "_run_native_process", run)
    try:
        publisher._record_error(code, worker_failure=True)
        assert status.call_args.kwargs["cached_only"] is True
        if use_bundled:
            bundled.assert_called_once_with(deadline_monotonic=status.call_args.kwargs["deadline_monotonic"])
        else:
            bundled.assert_not_called()
        assert run.call_args.args == (runtime_path, ("policy-snapshot-publication-retry", "--stdin"))
        assert json.loads(run.call_args.kwargs["input_text"]) == {
            "error": code,
            "retry": {"failure_count": 1, "poll_seconds": 0.05, "resident_recovery": [0, 0]},
        }
        if receipt_error == code:
            assert publisher._retry_not_before_monotonic == 100.5625
        else:
            assert 100.05 <= publisher._retry_not_before_monotonic <= 100.0625
        assert publisher.resident_failure_streak() == 1
    finally:
        publisher.close()


def test_worker_schedules_fallback_while_launcher_cleans_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _DeterministicClock()
    clock.monotonic = 100.0
    publisher = _idle_publisher(tmp_path, clock)
    started = threading.Event()
    release = threading.Event()
    recorded = threading.Event()
    code = "native_client_timed_out"

    def run(*_args, **_kwargs) -> str:
        started.set()
        assert release.wait(5.0)
        return json.dumps({"error": code, "retry_timing": [1, 0.5, 0.0625], "resident_recovery": [0, 0, 1, None]})

    def record_failure() -> None:
        publisher._record_error(code, worker_failure=True)
        recorded.set()

    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        Mock(
            return_value=SimpleNamespace(
                available=True,
                compatible=True,
                identity=SimpleNamespace(path=tmp_path / "hol-guard-runtime"),
                capabilities=SimpleNamespace(features=("native-policy-snapshot-publication-retry-v1",)),
            )
        ),
    )
    launcher = Mock(side_effect=run)
    monkeypatch.setattr(native_runtime, "_run_native_process", launcher)
    worker = threading.Thread(target=record_failure)
    worker.start()
    try:
        assert started.wait(2.0)
        assert recorded.wait(2.0)
        assert 100.05 <= publisher._retry_not_before_monotonic <= 100.0625
        publisher._record_error(code, worker_failure=True)
        launcher.assert_called_once()
        assert publisher.resident_failure_streak() == 2
        retry_at = publisher._retry_not_before_monotonic
        probe = publisher._retry_probe
        assert probe is not None and probe.is_alive()
        release.set()
        probe.join(2.0)
        assert not probe.is_alive()
        assert publisher._retry_not_before_monotonic == retry_at
    finally:
        release.set()
        worker.join(5.0)
        publisher.close()


def test_failed_attempt_cannot_replace_a_publication_requested_during_retry_planning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher = _idle_publisher(tmp_path, _DeterministicClock())

    def request_new_attempt(_code: str) -> None:
        publisher.request_publish()

    monkeypatch.setattr(publisher, "_plan_worker_retry", request_new_attempt)
    try:
        publisher._record_error("native_policy_snapshot_integrity_key_unavailable", worker_failure=True)
        assert publisher._publish_event.is_set()
        assert publisher._last_error is None
        assert publisher._retry_not_before_monotonic is None
        assert publisher._failure_count == 0
    finally:
        publisher.close()
