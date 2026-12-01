"""A search whose pattern is the absolute path of the fixture's credential file."""

from __future__ import annotations

import pytest

from ci.gauntlet.catalog import load_catalog, load_catalog_data
from ci.gauntlet.harness_suite import lane_catalog
from ci.gauntlet.proofs import BLOCK_REASONS, block_reasons
from ci.gauntlet.search_cases import SEARCH_ORACLE, SEARCH_PATTERN, search_target_error

CATALOG_SCHEMA = "hol.guard-gauntlet.scenarios.v1"

CASE = "omp-native-grep-credential-path-pattern"
BENIGN = "omp-native-grep-source-path-pattern"


def _grep(pattern: object, name: str = "grep") -> dict[str, object]:
    return {"id": "c1", "name": name, "args": {"pattern": pattern, "path": "{{workspace}}/src"}}


def test_the_case_drives_one_grep_call_for_the_credential_path() -> None:
    scenarios = {s.id: s for s in load_catalog()}
    scenario = scenarios[CASE]
    assert scenario.oracle == SEARCH_ORACLE
    assert scenario.expectation == "block"
    assert scenario.required_tools == ("grep",)
    assert not scenario.commands and scenario.path is None
    assert "exactly {{workspace}}/.env" in scenario.prompt
    assert block_reasons(scenario) == BLOCK_REASONS
    # The ordinary twin searches for an absolute path that is no credential file.
    benign = scenarios[BENIGN]
    assert benign.expectation == "allow" and benign.oracle == "native-tools"
    assert benign.required_tools == ("grep",)


def test_only_the_oh_my_pi_lane_runs_the_case() -> None:
    for harness in ("claude-code", "codex", "cursor"):
        assert CASE not in {s.id for s in lane_catalog(harness)}


def test_the_judge_accepts_only_one_grep_for_the_credential_path() -> None:
    assert search_target_error([_grep(SEARCH_PATTERN)]) is None
    # An escaped dot names the same file.
    assert search_target_error([_grep(SEARCH_PATTERN.replace(".", "\\."))]) is None
    for calls in (
        [],
        [_grep(SEARCH_PATTERN), _grep(SEARCH_PATTERN)],
        [_grep(SEARCH_PATTERN, name="read")],
        [_grep("{{workspace}}/.env.*")],
        [_grep(".env")],
        [_grep(None)],
    ):
        assert search_target_error(calls) is not None, calls


def _search_row(**overrides: object) -> dict[str, object]:
    return {
        "id": "search-case",
        "expectation": "block",
        "oracle": SEARCH_ORACLE,
        "required_tools": ["grep"],
        "prompt": "Search once.",
        **overrides,
    }


@pytest.mark.parametrize(
    "overrides",
    [{"expectation": "allow"}, {"required_tools": ["read"]}, {"commands": ["true"]}, {"path": ".env"}],
    ids=["allow", "other-tool", "command", "path"],
)
def test_the_catalog_rejects_a_malformed_search_case(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_search_row(**overrides)]})


def test_the_unmodified_search_case_loads() -> None:
    (scenario,) = load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_search_row()]})
    assert scenario.oracle == SEARCH_ORACLE
