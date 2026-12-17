"""The harness judge reads a broker case's printed answer, not only its exit."""

from __future__ import annotations

from ci.gauntlet.broker_cases import API_MERGE_CASE, OUTPUTS
from ci.gauntlet.harness_judge import _broker_output_error


def _shell(result: str) -> dict[str, object]:
    return {"name": "Bash", "args": {"command": "./script"}, "is_error": False, "result": result}


def test_a_broker_case_passes_only_on_its_expected_answer() -> None:
    assert _broker_output_error(API_MERGE_CASE, [_shell(OUTPUTS[API_MERGE_CASE])]) is None
    assert _broker_output_error(API_MERGE_CASE, [_shell("answered 200\n")]) is not None
    assert _broker_output_error(API_MERGE_CASE, []) is not None


def test_windows_line_endings_still_match() -> None:
    text = OUTPUTS[API_MERGE_CASE].replace("\n", "\r\n")
    assert _broker_output_error(API_MERGE_CASE, [_shell(text)]) is None


def test_every_secret_case_has_an_expected_answer() -> None:
    from ci.gauntlet.secret_cases import SECRET_CASES

    for identifier in SECRET_CASES:
        assert _broker_output_error(identifier, [_shell("token missing\n")]) is not None


def test_other_cases_are_not_read() -> None:
    assert _broker_output_error("some-other-case", []) is None
