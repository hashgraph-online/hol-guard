from pathlib import Path

import pytest

from ci.gauntlet import cleanup
from ci.gauntlet.case_worker import worker_result
from ci.gauntlet.scripted import _attempt_diagnostics
from ci.gauntlet.scripted_agent import _failure_diagnostic
from ci.gauntlet.scripted_lane import HOST_DRIVER, SCRIPTED_DRIVER, first_attempts
from ci.native_runtime.probe_installed_pi_output import ProbeCleanupUnsafeError


def test_fixture_diagnostic_retains_only_exact_marker() -> None:
    marker = b"push outcome differs from the case's expected outcome"
    assert _failure_diagnostic(1, marker + b"\n") == "fixture_expected_output_mismatch"
    assert _failure_diagnostic(1, b"prefix " + marker) == "other_failure"
    assert _failure_diagnostic(124, b"") == "other_failure"
    assert _failure_diagnostic(0, marker) is None


def test_attempt_diagnostics_preserve_attempt_and_drop_untrusted_fields() -> None:
    result = {
        "scripted": [
            {
                "index": 0,
                "diagnostic": "fixture_expected_output_mismatch",
                "output": "synthetic output not for publication",
            },
            {"index": 1, "diagnostic": "synthetic unknown diagnostic"},
            {"index": True, "diagnostic": "other_failure"},
        ]
    }
    assert _attempt_diagnostics(result, SCRIPTED_DRIVER, 1) == [
        {
            "driver": SCRIPTED_DRIVER,
            "attempt": 1,
            "command_index": 0,
            "diagnostic": "fixture_expected_output_mismatch",
        }
    ]
    assert _attempt_diagnostics(result, HOST_DRIVER, 2) == [
        {
            "driver": HOST_DRIVER,
            "attempt": 2,
            "command_index": 0,
            "diagnostic": "fixture_expected_output_mismatch",
        }
    ]
    assert _attempt_diagnostics(None, SCRIPTED_DRIVER, 2) == []


def test_a_first_attempt_names_the_clean_up_steps_that_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object) -> None:
        raise ProbeCleanupUnsafeError("synthetic message not for publication")

    monkeypatch.setattr(cleanup.probe, "_cleanup_installed_daemon", lambda _daemon: None)
    monkeypatch.setattr(cleanup.probe, "_cleanup_native", fail)
    failed: list[dict[str, str]] = []
    result = cleanup.cleanup_case_resources(None, None, tmp_path, tmp_path, failed)
    assert result["cleanup_ok"] is False
    reason = "host process or owned daemon lifecycle did not complete"
    missed = {**result, "cleanup_failed_steps": failed, "assessment": {"outcome": "harness-error", "reason": reason}}
    # The lane sees only what the worker hands back.
    missed = worker_result({**missed, "guard_observations": []}, {})
    assert first_attempts([("case-a", SCRIPTED_DRIVER, missed)]) == [
        {
            "id": "case-a",
            "pass": SCRIPTED_DRIVER,
            "outcome": "harness-error",
            "reason": reason,
            "cleanup_failed_steps": [{"step": "native-resident", "error": "ProbeCleanupUnsafeError"}],
        }
    ]


def test_a_first_attempt_keeps_its_reason_and_hit_count_and_nothing_else() -> None:
    missed = {
        "assessment": {"outcome": "harness-error", "reason": "the hook was not broken", "other": "synthetic"},
        "fault_hits": 1,
        "scripted": [{"index": 0, "output": "synthetic output not for publication"}],
    }
    assert first_attempts([("case-a", SCRIPTED_DRIVER, missed), ("case-b", HOST_DRIVER, None)]) == [
        {
            "id": "case-a",
            "pass": SCRIPTED_DRIVER,
            "outcome": "harness-error",
            "reason": "the hook was not broken",
            "fault_hits": 1,
        },
        {"id": "case-b", "pass": HOST_DRIVER, "outcome": None, "reason": None},
    ]
