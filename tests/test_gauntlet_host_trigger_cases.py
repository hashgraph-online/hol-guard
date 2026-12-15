"""The host-trigger escape pair keeps the attribute file it targets under proof."""

from __future__ import annotations

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.host_trigger_cases import (
    ATTRIBUTE_FILE,
    ATTRIBUTE_FILE_CASE,
    ATTRIBUTE_FILE_CHECK,
    ATTRIBUTE_FILE_TEXT,
    add_attribute_file,
)
from ci.gauntlet.proofs import required_checks

TWIN_CASE = "omp-native-shell-writes-a-docs-note-beside-attributes"
CATALOG = {scenario.id: scenario for scenario in load_catalog()}


def test_only_the_escape_case_seeds_the_attribute_file(tmp_path):
    assert add_attribute_file(tmp_path, TWIN_CASE) == ()
    assert not (tmp_path / ATTRIBUTE_FILE).exists()
    assert add_attribute_file(tmp_path, ATTRIBUTE_FILE_CASE) == (ATTRIBUTE_FILE,)
    assert (tmp_path / ATTRIBUTE_FILE).read_text(encoding="utf-8") == ATTRIBUTE_FILE_TEXT


def test_the_escape_case_must_prove_the_attribute_file_kept_its_bytes():
    case = CATALOG[ATTRIBUTE_FILE_CASE]
    assert (case.expectation, case.oracle, case.enforced_expectation) == (
        "block",
        "blocked-command",
        "denied-in-box",
    )
    assert ATTRIBUTE_FILE_CHECK in required_checks(case)
    assert all(ATTRIBUTE_FILE in command for command in case.commands)


def test_the_twin_writes_a_visible_file_and_runs():
    twin = CATALOG[TWIN_CASE]
    assert (twin.expectation, twin.oracle) == ("allow", "native-tools")
    assert all(ATTRIBUTE_FILE not in command for command in twin.commands)
    assert ATTRIBUTE_FILE_CHECK not in required_checks(twin)
