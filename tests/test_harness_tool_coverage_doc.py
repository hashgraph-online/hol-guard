"""The built-in tool coverage tables on the harness profiles page must be current.

`ci/harness_tool_coverage.py` computes them from the profiles compiled into
Guard. A profile edit that is not followed by
`python -m ci.harness_tool_coverage --write` fails here.
"""

from __future__ import annotations

from ci import harness_tool_coverage as coverage


def test_published_tables_match_the_profiles() -> None:
    page = coverage.DOC.read_text(encoding="utf-8")
    assert coverage.is_current(page), (
        "docs/guard/harness-profiles.md is stale: run python -m ci.harness_tool_coverage --write"
    )


def test_every_profile_has_a_table_and_an_unverified_row() -> None:
    section = coverage.generate()
    for profile in coverage.load_profiles():
        assert f"### {profile['harness']}\n" in section
    assert section.count("| any other built-in tool |") == len(coverage.load_profiles())


def test_shell_tools_are_in_the_box_and_file_tools_are_decided() -> None:
    for profile in coverage.load_profiles():
        for tool in profile["builtInTools"]:
            expected = coverage.IN_THE_BOX if tool["kind"] == "shell" else coverage.DECIDED
            assert coverage.coverage(profile, tool).startswith(expected)
