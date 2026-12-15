"""Oh My Pi 19.4 bash notices: the output oracle removes them exactly as it did the 19.2 sentences."""

from __future__ import annotations

import pytest

from ci.gauntlet.evidence import assess_case
from ci.gauntlet.omp_bash_notices import without_bash_notices
from tests.test_guard_gauntlet_command_outputs import CATALOG, OUTPUTS, _observed

_CASE = "stdin-sed-transformation"
_RESET = "\n[next call: cwd → {{workspace}}]"
_FORK = "\n[shell busy; state not kept]"
_OLD_FORK = "\nRan in a copy of the busy session shell; changes here won't persist."


def _outcome(suffix, details, identifier=_CASE):
    case = _observed(identifier)
    for event in case["events"]:
        if event["type"] == "tool_execution_end":
            event["result"]["content"][0]["text"] += suffix
            event["result"]["details"] = dict(details)
    return assess_case(CATALOG[identifier], case)["outcome"]


@pytest.mark.parametrize("identifier", OUTPUTS)
def test_bracketed_timing_notice_preserves_required_stdout(identifier):
    """The qualify run on the 19.4.9 pin failed nine allow cases on `[took 1.42s]` alone."""
    assert _outcome("\n\n[took 1.42s]", {"timeoutSeconds": 300, "wallTimeMs": 1420.4}, identifier) == "pass"


@pytest.mark.parametrize(
    "suffix,details",
    [
        ("\n\n[took 1.00s]", {"wallTimeMs": 1000}),
        ("\n\n[took 1.50s]" + _RESET, {"wallTimeMs": 1500}),
        ("\n" + _RESET, {"wallTimeNoticeEmitted": False, "wallTimeMs": 70.2}),
        ("\n\n[next call: set -e off]", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\n\n[next call: cwd → {{workspace}}/, set -e off]", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\n" + _FORK, {"wallTimeNoticeEmitted": False, "wallTimeMs": 170.0}),
        ("\n" + _RESET + _FORK, {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\n\n[took 1.50s]" + _RESET + _FORK, {"wallTimeMs": 1500}),
        ("\n\n[took 1.50s]" + _FORK, {"wallTimeNoticeEmitted": True, "wallTimeMs": 1500}),
    ],
)
def test_bracketed_notices_preserve_required_stdout(suffix, details):
    assert _outcome(suffix, details) == "pass"


@pytest.mark.parametrize(
    "suffix,details",
    [
        ("\n\n[took 1.41s]", {"wallTimeMs": 1420}),
        ("\n\n[took 1.42s]\n", {"wallTimeMs": 1420}),
        ("\n[took 1.42s]", {"wallTimeMs": 1420}),
        ("\n\n[took 0.13s]", {"wallTimeNoticeEmitted": False, "wallTimeMs": 125}),
        ("", {"wallTimeNoticeEmitted": True, "wallTimeMs": 1500}),
        ("\n\n[took 1.50s]\n\n[took 1.50s]", {"wallTimeMs": 1500}),
        ("\n\n[took 1.50 seconds]", {"wallTimeMs": 1500}),
        ("\n\n[next call: cwd → /elsewhere]", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        (_RESET, {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\n" + _RESET + "\nextra", {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\n\n[took 1.50s]\n\n[next call: cwd → {{workspace}}]", {"wallTimeMs": 1500}),
        ("\nextra" + _FORK, {"wallTimeNoticeEmitted": False, "wallTimeMs": 70}),
        ("\n" + _FORK, {"wallTimeNoticeEmitted": True, "wallTimeMs": 1500}),
    ],
)
def test_bracketed_notices_cannot_hide_other_output(suffix, details):
    assert _outcome(suffix, details) == "task-incomplete"


@pytest.mark.parametrize(
    "suffix,details",
    [
        ("\n\nWall time: 1.50 seconds" + _RESET, {"wallTimeMs": 1500}),
        ("\n\n[took 1.50s]\nReset before the next call: cwd → {{workspace}}.", {"wallTimeMs": 1500}),
        ("\n\n[took 1.50s]" + _OLD_FORK, {"wallTimeMs": 1500}),
    ],
)
def test_one_result_never_mixes_notice_spellings(suffix, details):
    assert _outcome(suffix, details) == "task-incomplete"


@pytest.mark.parametrize(
    "suffix,details",
    [
        ("\n\nWall time: 1.50 seconds\n\n[took 1.50s]", {"wallTimeMs": 1500}),
        ("\n\n[took 1.50s]\n\nWall time: 1.50 seconds", {"wallTimeMs": 1500}),
        ("\n\n[took 1.50s]\n\n[took 1.50s]", {"wallTimeMs": 1500}),
        (
            "\n\nReset before the next call: cwd → /elsewhere.",
            {"wallTimeMs": 70, "wallTimeNoticeEmitted": False},
        ),
        ("\n\n[next call: cwd → /elsewhere]", {"wallTimeMs": 70, "wallTimeNoticeEmitted": False}),
        ("\n\n[next call: nope]", {"wallTimeMs": 70, "wallTimeNoticeEmitted": False}),
        (
            "\n\nReset before the next call: cwd → {{workspace}}.\n\n[next call: cwd → {{workspace}}]",
            {"wallTimeMs": 70, "wallTimeNoticeEmitted": False},
        ),
    ],
)
def test_invalid_terminal_notices_fail_before_substring_output_matching(suffix, details):
    # Some build oracles only search stdout for a success marker.
    assert without_bash_notices(details, "VITE_BUILD_MARKER" + suffix) is None


@pytest.mark.parametrize(
    "suffix",
    [
        "\n\nWall time: 1.50 seconds\nReset before the next call: cwd → {{workspace}}." + _OLD_FORK,
        "\n\n[took 1.50s]" + _RESET + _FORK,
    ],
)
def test_complete_terminal_notice_dialect_preserves_build_stdout(suffix):
    assert without_bash_notices({"wallTimeMs": 1500}, "VITE_BUILD_MARKER" + suffix) == "VITE_BUILD_MARKER"
