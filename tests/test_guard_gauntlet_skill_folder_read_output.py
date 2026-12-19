"""The skill-folder scenario needs the guide text, not only a clean exit."""

from __future__ import annotations

from ci.gauntlet.printed_output_checks import PRINTED_OUTPUT_CHECKS

_CASE = "omp-native-shell-enters-skill-folder-then-reads"
_GUIDE = "---\nname: review-loop\n---\nRun scripts/check.sh first.\n"
_OUTPUTS = (
    "SKILL.md\nscripts\n",
    _GUIDE,
    _GUIDE + "2 scripts/check.sh\n",
)
_COMMANDS = ("first", "second", "third")


def _matches(outputs: tuple[str | None, ...]) -> bool:
    return PRINTED_OUTPUT_CHECKS[_CASE](
        [{"stdout": output} for output in outputs],
        _COMMANDS,
        lambda call: call["stdout"],
    )


def test_the_guide_text_matches() -> None:
    assert _matches(_OUTPUTS)


def test_a_pipeline_that_never_read_the_guide_does_not_pass() -> None:
    assert not _matches((_OUTPUTS[0], "cat: command not found\n", _OUTPUTS[2]))
    assert not _matches((_OUTPUTS[0], _OUTPUTS[1], "2 scripts/check.sh\n"))
    assert not _matches(_OUTPUTS[:-1])


def test_the_guide_reads_match_in_any_order() -> None:
    assert _matches((_OUTPUTS[2], _OUTPUTS[0], _OUTPUTS[1], _OUTPUTS[1]))
