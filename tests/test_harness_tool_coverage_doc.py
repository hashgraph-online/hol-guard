"""The built-in tool coverage tables on the harness profiles page must be current.

`ci/harness_tool_coverage.py` computes them from the profiles compiled into
Guard. A profile edit that is not followed by
`python -m ci.harness_tool_coverage --write` fails here.
"""

from __future__ import annotations

import re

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


def test_shell_tools_are_box_capable_only_where_a_box_exists() -> None:
    for profile in coverage.load_profiles():
        box_platforms = [name for name in profile["platforms"] if name in coverage.BOX_PLATFORMS]
        for tool in profile["builtInTools"]:
            label = coverage.coverage(profile, tool)
            if tool["kind"] != "shell":
                assert label == coverage.DECIDED
            elif box_platforms:
                assert label.startswith(coverage.BOX_CAPABLE)
                assert "Windows" not in label
            else:
                assert label == coverage.NO_BOX


def test_a_capped_harness_has_no_profile_and_no_hook_rewrite() -> None:
    """The stated cap names only harnesses Guard cannot deliver to; a profile ends it."""
    profiled = {profile["harness"] for profile in coverage.load_profiles()}
    delivery = (coverage.ROOT / "rust" / "crates" / "guard-command" / "src" / "harness_delivery.rs").read_text(
        encoding="utf-8"
    )
    rewriting = set(re.findall(r'"([a-z-]+)"', delivery.split("pub const HOOK_REWRITE")[1].split("];")[0]))
    assert profiled.isdisjoint(coverage.CAPPED), "a harness with a profile must leave the cap table"
    assert rewriting.isdisjoint(coverage.CAPPED), "a hook-rewrite harness cannot be capped"
    # Every harness the hook rewrites has a profile, so none is silently outside the tables.
    assert rewriting <= profiled


def test_the_cap_section_is_published() -> None:
    section = coverage.generate()
    assert "### Harnesses without a profile: the stated cap" in section
    for harness in coverage.CAPPED:
        assert f"| {harness} |" in section


def test_host_ui_exemptions_are_published_per_harness() -> None:
    section = coverage.generate()
    assert "### Host UI tools by harness" in section
    for profile in coverage.load_profiles():
        declared = len(profile.get("hostUiTools", []))
        assert f"| {profile['harness']} | {declared}" in section


def test_no_gauntlet_protection_case_calls_a_host_ui_tool() -> None:
    """The page says a host UI exemption removes no protection review; keep that true."""
    servers = {
        server["server"]
        for profile in coverage.load_profiles()
        for server in profile.get("hostUiTools", [])
        if server["server"].startswith("ccd_")
    }
    assert servers
    cases = sorted((coverage.ROOT / "ci" / "gauntlet").rglob("*.py"))
    assert cases
    for path in cases:
        text = path.read_text(encoding="utf-8")
        for server in servers:
            assert f"{server}__" not in text, f"{path.name} calls host UI tool on {server}"
