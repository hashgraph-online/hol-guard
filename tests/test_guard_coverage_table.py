"""The bundled native coverage projection on older or hostless scanners."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

from pathlib import Path

import pytest


def test_static_coverage_table_replies_are_independent() -> None:
    from codex_plugin_scanner import guard_coverage_bridge as coverage

    selections = [("codex", ("shell", "prompt", "shell")), ("unknown", ("prompt",))]
    first = coverage._legacy_projection(selections)
    assert [row["surface"] for row in first[0]] == ["shell", "prompt", "shell"]
    assert first[1] == []
    first[0][0]["claims"] = []
    second = coverage._legacy_projection(selections)
    assert second[0][0]["claims"] == second[0][2]["claims"]
    assert second[0][0]["claims"]


@pytest.mark.parametrize("fault", ["missing-table", "changed-table", "changed-contract"])
def test_static_coverage_table_withholds_claims_on_asset_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    from codex_plugin_scanner import guard_coverage_bridge as coverage

    directory = coverage.files("codex_plugin_scanner.guard.contracts")
    table = "scanner-guard-coverage-table.v1.json"
    contract = "harness-protection-contracts.v1.json"
    for name in (table, contract):
        (tmp_path / name).write_bytes(directory.joinpath(name).read_bytes())
    if fault == "missing-table":
        (tmp_path / table).unlink()
    else:
        changed = tmp_path / (table if fault == "changed-table" else contract)
        changed.write_bytes(changed.read_bytes() + b" ")
    monkeypatch.setattr(coverage, "files", lambda _package: tmp_path)
    coverage._coverage_table.cache_clear()
    try:
        assert coverage._legacy_projection([("codex", ("prompt",))]) == [[]]
    finally:
        coverage._coverage_table.cache_clear()


def test_windows_line_endings_keep_exact_declared_claims(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner import guard_coverage_bridge as coverage

    selection = [("codex", ("prompt", "shell"))]
    expected = coverage._legacy_projection(selection)
    assert expected[0]
    directory = coverage.files("codex_plugin_scanner.guard.contracts")
    for name in ("scanner-guard-coverage-table.v1.json", "harness-protection-contracts.v1.json"):
        (tmp_path / name).write_bytes(directory.joinpath(name).read_bytes().replace(b"\n", b"\r\n"))
    monkeypatch.setattr(coverage, "files", lambda _package: tmp_path)
    coverage._coverage_table.cache_clear()
    try:
        assert coverage._legacy_projection(selection) == expected
    finally:
        coverage._coverage_table.cache_clear()
