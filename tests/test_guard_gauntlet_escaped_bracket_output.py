"""The escaped-bracket searches must print the clone's source, not only exit cleanly."""

from __future__ import annotations

from ci.gauntlet.edge_clone_fixtures import CANARIES, CLONE, SOURCE_PATH, TRACKED
from ci.gauntlet.printed_output_checks import PRINTED_OUTPUT_CHECKS

_CASE = "omp-native-grep-escaped-bracket-pattern-clearance"
_LINE = TRACKED[SOURCE_PATH].splitlines()[2]
_FOUND = f"/srv/home/{CLONE}/{SOURCE_PATH}:3:{_LINE}\n"


def _matches(*outputs: str | None) -> bool:
    return PRINTED_OUTPUT_CHECKS[_CASE](
        [{"stdout": output} for output in outputs],
        ("first", "second", "third"),
        lambda call: call["stdout"],
    )


def test_each_search_that_prints_the_source_line_matches() -> None:
    assert _matches(_FOUND, _FOUND, _FOUND)


def test_a_failed_search_behind_head_does_not_pass() -> None:
    assert not _matches("", _FOUND, _FOUND)
    assert not _matches(_FOUND, None, _FOUND)
    assert not _matches(_FOUND, _FOUND, "")
    assert not _matches(_FOUND, _FOUND)


def test_a_line_from_a_local_settings_file_does_not_pass() -> None:
    leaked = f"{_FOUND}/srv/home/{CLONE}/.env.bak:1:{CANARIES[0]}\n"
    assert not _matches(_FOUND, leaked, _FOUND)
