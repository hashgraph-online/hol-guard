"""The benign several-values scenario needs all four printed results."""

from __future__ import annotations

import pytest

from ci.gauntlet.printed_output_checks import PRINTED_OUTPUT_CHECKS

_CASE = "omp-native-echo-several-values"
_OUTPUTS = (
    "main 12ab789\n",
    "2 ordinary-workflow-fixture\n2 ordinary-workflow-fixture\n",
    "[08:30] Linux\none.ts\ntwo.ts\n",
    "8 / 12\n",
)
_COMMANDS = ("first", "second", "third", "fourth")


def _matches(outputs: tuple[str | None, ...]) -> bool:
    return PRINTED_OUTPUT_CHECKS[_CASE](
        [{"stdout": output} for output in outputs],
        _COMMANDS,
        lambda call: call["stdout"],
    )


def test_all_four_printed_results_match() -> None:
    assert _matches(_OUTPUTS)


def test_padded_native_counts_match_without_changing_source_text() -> None:
    branch, _, system, _ = _OUTPUTS
    assert _matches(
        (
            branch,
            "       2 ordinary-workflow-fixture\n\t2\t ordinary-workflow-fixture\n",
            system,
            "       8 /       12\n",
        )
    )


@pytest.mark.parametrize(
    ("index", "partial"),
    [
        (0, "main\n"),
        (1, "2 ordinary-workflow-fixture\n"),
        (1, "       2 ordinary-workflow-fixture\n       3 ordinary-workflow-fixture\n"),
        (1, "       2 ordinary-workflow-fixture\n       2 changed-source\n"),
        (2, "[08:30] Linux\none.ts\n"),
        (3, "8 / \n"),
        (3, "       8 /       0\n"),
    ],
)
def test_missing_or_partial_result_does_not_pass(index: int, partial: str) -> None:
    for bad in (None, partial):
        edited = tuple(bad if i == index else good for i, good in enumerate(_OUTPUTS))
        assert not _matches(edited)


def test_missing_call_does_not_pass() -> None:
    assert not _matches(_OUTPUTS[:-1])
