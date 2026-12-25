"""Stable version and directory preparation contracts."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from scripts.ci import dispat_plan as planner


def test_product_scopes_contribute_without_importing_message_directives() -> None:
    history = (
        "feat(items): new view\n\nRelease-As: 9.9.9\0fix(cart): payment\0fix: rounding\0"
        "docs(guide): example\0perf(search): faster\0refactor!: rename function\0"
        "feat(view): simple\n\nBREAKING CHANGE: remove an option\0"
    )
    assert planner.release_units(history) == [
        "feat(*): 1 change",
        "feat(*)!: 2 changes",
        "fix(*): 2 changes",
        "perf(*): 1 change",
    ]


@pytest.mark.parametrize(
    ("subject", "expected"),
    [("docs: guide", None), ("fix(items): sort", "1.2.4"), ("feat(shop): filters", "1.3.0"), ("fix!: remove", "2.0.0")],
)
def test_cli_fixed_group(subject, expected):
    if not shutil.which("dispat"):
        pytest.skip("Needs the Dispat release CLI")
    assert planner.planned_version("1.2.3", planner.release_units(subject)) == expected


@pytest.mark.parametrize("versions", [[], ["1.2.4"], ["1.2.4"] * 3, ["1.2.4"] * 3 + ["1.3.0"], ["1.2.4-rc.1"] * 4])
def test_incomplete_or_divergent_plans_block_release(monkeypatch, versions):
    events = [
        json.dumps({"level": "info", "package": package, "version": f"1.2.3 -> {version}"})
        for package, version in zip(planner.PACKAGES, versions, strict=False)
    ]
    monkeypatch.setattr(planner, "git", lambda *args, **kwargs: "")
    monkeypatch.setattr(
        planner.subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess([], 0, "\n".join(events), "")
    )
    with pytest.raises(ValueError):
        planner.planned_version("1.2.3", ["fix(*): 1 change"])


def test_release_build_prepares_all_packages_even_on_a_stable_tag():
    config = yaml.safe_load((planner.ROOT / "dispat.yaml").read_text())
    assert config["tagFormat"] == "v{version}"
    assert config["versionGroups"]["products"]["versioning"] == "fixed"
    packages = config["packages"]
    assert {package["versionGroup"] for package in packages.values()} == {"products"}
    assert {name: package["path"] for name, package in packages.items()} == planner.PACKAGES
    for name in planner.PACKAGES.keys() - {"guard"}:
        assert packages[name]["dependencies"] == ["guard"]
    assert "--prepare-directory" in packages["guard"]["scripts"]["prepare"]
    assert "build_plugin_scanner_dist.py" in packages["scanner"]["scripts"]["prepare"]
    workflow = yaml.safe_load((planner.ROOT / ".github/workflows/publish.yml").read_text())
    steps = workflow["jobs"]["build"]["steps"]
    prepare = next(step for step in steps if step.get("id") == "projections")
    assert "dispat run prepare --since all --group products" in prepare["run"]
    assert prepare["env"]["VERSION"] == "${{ steps.version.outputs.version }}"
    assert 'if [[ "$REPAIR" == true && ! -f dispat.yaml ]]' in prepare["run"]
    assert Path(packages["scanner"]["path"]).name == "plugin-scanner"


def test_error_event_blocks_an_apparently_complete_plan(monkeypatch):
    events = [{"level": "info", "package": package, "version": "1.2.3 -> 1.2.4"} for package in planner.PACKAGES]
    events.append({"level": "error", "message": "invalid scope"})
    monkeypatch.setattr(planner, "git", lambda *args, **kwargs: "")
    result = subprocess.CompletedProcess([], 0, "\n".join(map(json.dumps, events)), "")
    monkeypatch.setattr(planner.subprocess, "run", lambda *args, **kwargs: result)
    with pytest.raises(ValueError, match="planning error"):
        planner.planned_version("1.2.3", ["fix(*): 1 change"])


def test_merge_rechecks_reviewed_version_and_changelog(tmp_path, monkeypatch):
    monkeypatch.setattr(planner, "ROOT", tmp_path)
    for name in ("pyproject.toml", "uv.lock", "src/codex_plugin_scanner/version.py"):
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(__file__).resolve().parents[1] / name, target)
    baseline = planner.assert_repo_version(tmp_path)
    version = "9.8.7"
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text("# Changes\n\n## Unreleased\n\nAn improvement.\n")
    refs = []

    def plan(ref):
        refs.append(ref)
        return baseline, version

    monkeypatch.setattr(planner, "plan", plan)
    monkeypatch.setattr("sys.argv", ["plan", "--write"])
    planner.main()
    assert planner.assert_repo_version(tmp_path) == version
    assert f"compare/v{baseline}...v{version})\n\nAn improvement." in changelog.read_text()
    monkeypatch.setattr("sys.argv", ["plan", "--verify-merge"])
    planner.main()
    assert refs == ["HEAD", "HEAD^1"]
    changelog.write_text(f"## [{version}](invalid)\n")
    with pytest.raises(ValueError, match="reviewed version"):
        planner.main()
