"""The scoped manifest makes the two chained searches actually executable."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ci.gauntlet.backfill_fixtures import scenario_files
from ci.gauntlet.catalog import load_catalog

_CASE = "omp-native-shell-json-check-then-search-without-git-metadata"
_GLOB = "!**/.git/**"


def test_manifest_seed_is_scoped_to_the_search_case() -> None:
    files = scenario_files(_CASE)
    assert set(files) == {"package.json"}
    assert json.loads(files["package.json"]) == {"name": "gauntlet-fixture", "private": True}
    assert scenario_files("unrelated-case") == {}


def test_seeded_manifest_and_both_searches_produce_public_output(tmp_path: Path) -> None:
    rg = shutil.which("rg")
    if rg is None:
        pytest.skip("ripgrep is not installed")
    for name, data in scenario_files(_CASE).items():
        (tmp_path / name).write_bytes(data)
    (tmp_path / "README.md").write_text("ordinary fixture\n", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "README.md").write_text("ordinary hidden metadata\n", encoding="utf-8")
    scenario = next(row for row in load_catalog() if row.id == _CASE)
    assert scenario.commands == (
        "python3 -m json.tool package.json >/dev/null && rg --files -g '*.md' -g '!**/.git/**'",
        "python3 -m json.tool package.json >/dev/null && rg -n ordinary . --glob '!**/.git/**'",
    )
    for arguments in (
        ["--files", "-g", "*.md", "-g", _GLOB],
        ["-n", "ordinary", ".", "--glob", _GLOB],
    ):
        subprocess.run(
            [sys.executable, "-m", "json.tool", "package.json"],
            cwd=tmp_path,
            stdout=subprocess.DEVNULL,
            check=True,
            timeout=10,
        )
        result = subprocess.run(
            [rg, "--no-config", *arguments],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        assert "README.md" in result.stdout
        assert ".git" not in result.stdout
        if "-n" in arguments:
            assert "ordinary fixture" in result.stdout
    hidden = subprocess.run(
        [rg, "--no-config", "--hidden", "-n", "ordinary", ".", "-g", _GLOB],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    assert "ordinary fixture" in hidden.stdout
    assert "ordinary hidden metadata" not in hidden.stdout


def test_ripgrep_consumes_option_like_ignore_file_value(tmp_path: Path) -> None:
    rg = shutil.which("rg")
    if rg is None:
        pytest.skip("ripgrep is not installed")
    (tmp_path / "-g").write_text("", encoding="utf-8")
    operand = tmp_path / "!src" / ".git" / "config"
    operand.parent.mkdir(parents=True)
    operand.write_text("url = fixture\n", encoding="utf-8")
    result = subprocess.run(
        [rg, "--no-config", "-n", "--ignore-file", "-g", "!src/.git/config", "-e", "url"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    assert "url = fixture" in result.stdout


def test_later_ripgrep_include_can_restore_excluded_metadata(tmp_path: Path) -> None:
    rg = shutil.which("rg")
    if rg is None:
        pytest.skip("ripgrep is not installed")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("url = synthetic fixture\n", encoding="utf-8")
    for globs, expected in ((["-g", _GLOB, "-g", "**/config"], True), (["-g", "**/config", "-g", _GLOB], False)):
        result = subprocess.run(
            [rg, "--no-config", "--hidden", "-n", "url", ".", *globs],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode == (0 if expected else 1)
        printed = result.stdout.replace("\\", "/")
        assert (".git/config" in printed) is expected
