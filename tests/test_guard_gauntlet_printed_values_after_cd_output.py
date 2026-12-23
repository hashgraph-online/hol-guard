"""The printed-values-after-cd scenario needs the figures those commands print."""

from __future__ import annotations

import pytest

from ci.gauntlet.printed_output_checks import PRINTED_OUTPUT_CHECKS

_CASE = "omp-native-shell-printed-values-after-cd"
_OUTPUTS = (
    "lines: 2\n",
    "batch-alpha.ts\nbatch-beta.ts\ncafé.ts\nmove-source.ts\none.ts\n"
    "password-reset-email.tsx\npath with spaces.ts\nsettings.ts\ntwo.ts\nfiles: 9\n",
    "head: 5dd5070\n",
    "5dd5070 Synthetic shapes\ncommits: 2\n",
    "ordinary-workflow-fixture\n",
)
_COMMANDS = ("first", "second", "third", "fourth", "fifth")


def _matches(outputs: tuple[str | None, ...]) -> bool:
    return PRINTED_OUTPUT_CHECKS[_CASE](
        [{"stdout": output} for output in outputs],
        _COMMANDS,
        lambda call: call["stdout"],
    )


def test_the_printed_figures_match() -> None:
    assert _matches(_OUTPUTS)


def test_a_different_short_hash_still_matches() -> None:
    edited = list(_OUTPUTS)
    edited[2] = "head: abcd1234ef\n"
    edited[3] = "abcd1234ef Synthetic shapes\ncommits: 2\n"
    assert _matches(tuple(edited))


@pytest.mark.parametrize(
    ("index", "partial"),
    [
        (0, "lines: \n"),
        (0, "lines: 1\n"),
        (1, "one.ts\nfiles: 1\n"),
        (1, "batch-alpha.ts\nbatch-beta.ts\ncafé.ts\nmove-source.ts\none.ts\n"
         "password-reset-email.tsx\npath with spaces.ts\nsettings.ts\ntwo.ts\nfiles: 8\n"),
        (2, "head: \n"),
        (3, "5dd5070 Synthetic shapes\ncommits: 1\n"),
        (3, "commits: 2\n"),
        (4, "\n"),
    ],
)
def test_missing_or_wrong_figure_does_not_pass(index: int, partial: str) -> None:
    for bad in (None, partial):
        edited = tuple(bad if i == index else good for i, good in enumerate(_OUTPUTS))
        assert not _matches(edited)


def test_missing_call_does_not_pass() -> None:
    assert not _matches(_OUTPUTS[:-1])
