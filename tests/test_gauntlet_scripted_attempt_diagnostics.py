from ci.gauntlet.scripted import _attempt_diagnostics
from ci.gauntlet.scripted_agent import _failure_diagnostic
from ci.gauntlet.scripted_lane import HOST_DRIVER, SCRIPTED_DRIVER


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
