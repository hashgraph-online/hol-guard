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
    approved = "${{ needs.authorize-pull-request-alpha.outputs.source_sha }}"
    assert workflow["jobs"]["package-tests"]["with"]["authorized-alpha-sha"] == approved
    assert prepare["env"]["ALPHA_SHA"] == approved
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
    changelog.write_text(f"## Unreleased\n\n## [{version}](invalid)\n")
    with pytest.raises(ValueError, match="reviewed version"):
        planner.main()


def test_successive_releases_keep_history_and_fill_empty_notes(tmp_path, monkeypatch):
    monkeypatch.setattr(planner, "ROOT", tmp_path)
    monkeypatch.setattr(planner, "sync_repo_version", lambda *args: None)
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text("# Updates\n\n## Unreleased\n\n### Fixed\n* First fix.\n\n## Earlier\n\nOld text.\n")
    planner.prepare_release("1.0.0", "1.0.1")
    planner.prepare_release("1.0.1", "1.0.2")
    text = changelog.read_text()
    assert planner.section(text, "## Unreleased")[1] == ""
    assert "full list of changes" in planner.section(text, planner.release_heading("1.0.1", "1.0.2"))[1]
    assert planner.section(text, planner.release_heading("1.0.0", "1.0.1"))[1] == "### Fixed\n* First fix."
    assert text.endswith("## Earlier\n\nOld text.\n")
    with pytest.raises(ValueError, match="Duplicate"):
        planner.prepare_release("1.0.1", "1.0.2")


def test_review_rejects_empty_notes_even_with_an_older_release(tmp_path, monkeypatch):
    monkeypatch.setattr(planner, "ROOT", tmp_path)
    monkeypatch.setattr(planner, "plan", lambda ref: ("1.0.0", "1.0.1"))
    monkeypatch.setattr(planner, "assert_repo_version", lambda root: "1.0.1")
    monkeypatch.setattr("sys.argv", ["plan", "--verify-merge"])
    heading = planner.release_heading("1.0.0", "1.0.1")
    (tmp_path / "CHANGELOG.md").write_text(f"## Unreleased\n\n{heading}\n\n## Earlier\n\nAn older change.\n")
    with pytest.raises(ValueError, match="release notes"):
        planner.main()


def test_reconcile_requires_matching_publication_and_keeps_later_notes(tmp_path, monkeypatch):
    monkeypatch.setattr(planner, "ROOT", tmp_path)
    monkeypatch.setattr(planner, "stable_tag", lambda ref: "v1.0.2")
    sha = "a" * 40
    original = "## Unreleased\n\nInitial note.\n"
    answers = {
        ("rev-parse", "v1.0.2^{commit}"): sha,
        ("show", f"{sha}:pyproject.toml"): '[project]\nversion = "1.0.0"',
        ("show", f"{sha}:CHANGELOG.md"): original.rstrip(),
    }
    monkeypatch.setattr(planner, "git", lambda *args: answers[args])
    writes = []
    monkeypatch.setattr(planner, "sync_repo_version", lambda root, version: writes.append(version))
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text(original)
    records = []

    def statuses(args, **kwargs):
        assert args[:3] == ["gh", "api", "--paginate"]
        assert "/commits/v1.0.2/status?" in args[3]
        assert ".sha as $sha | .statuses[]" in args[-1]
        assert "published 1.0.2" in args[-1] and "success" in args[-1]
        return "\n".join(records)

    monkeypatch.setattr(planner.subprocess, "check_output", statuses)
    for version in ("1.0.2", "1.0.3"):
        with pytest.raises(ValueError, match="newer stable tag"):
            planner.reconcile(version)
    with pytest.raises(ValueError, match="tagged source"):
        planner.reconcile("1.0.1")
    for result in ("", "b" * 40):
        records.append(result)
        with pytest.raises(ValueError, match="completed stable"):
            planner.reconcile("1.0.0")
    records.append(sha)
    changelog.write_text(original + "Subsequent change.\n")
    with pytest.raises(ValueError, match="notes changed"):
        planner.reconcile("1.0.0")
    assert not writes
    assert "Subsequent change." in changelog.read_text()
    changelog.write_text(original)
    monkeypatch.setattr("sys.argv", ["plan", "--reconcile"])
    monkeypatch.setattr(planner, "assert_repo_version", lambda root: "1.0.0")
    planner.main()
    assert writes == ["1.0.2"]
    assert planner.section(changelog.read_text(), planner.release_heading("1.0.0", "1.0.2"))[1] == "Initial note."


@pytest.mark.parametrize(
    ("approved", "repair", "deleted", "configured", "expected"),
    [
        ("", False, False, False, "fail"),
        ("wrong", False, False, False, "fail"),
        ("approved", False, True, False, "fail"),
        ("approved", False, False, False, "legacy"),
        ("", True, False, False, "legacy"),
        ("approved", False, False, True, "dispat"),
        ("", False, False, True, "dispat"),
    ],
)
def test_authorized_legacy_preparation_and_parallel_tests(tmp_path, approved, repair, deleted, configured, expected):
    workflows = planner.ROOT / ".github/workflows"
    build = yaml.safe_load((workflows / "publish.yml").read_text())["jobs"]["build"]
    projections = next(step for step in build["steps"] if step.get("id") == "projections")
    tests = yaml.safe_load((workflows / "dispat-tests.yml").read_text())["jobs"]["test"]["steps"][-1]
    if configured:
        (tmp_path / "dispat.yaml").touch()
    stubs = """
    set -eo pipefail
    git() { case "$1" in rev-parse) echo approved ;; log) echo "$HISTORY" ;; *) exit 2 ;; esac; }
    cargo() { echo "$*"; }
    uv() { :; }
    python() { echo "legacy $*"; echo ok > package-tests.xml; }
    dispat() { echo "dispat $*"; echo ok > package-tests.xml; exit 0; }
    """
    env = dict(
        ALPHA_SHA=approved,
        LEGACY_SHA="approved" if repair else approved,
        HOL_GUARD_BUILD_SHA="approved",
        HISTORY="deleted" if deleted else "",
        REPAIR=str(repair).lower(),
        RUNNER_TEMP=str(tmp_path),
        GITHUB_ENV=str(tmp_path / "env"),
        SCCACHE_PATH="true",
    )

    def run(step, **extra):
        return subprocess.run(
            ["bash", "-c", stubs + step["run"]], cwd=tmp_path, env=env | extra, capture_output=True, text=True
        )

    result = run(projections)
    assert (result.returncode == 0) == (expected != "fail"), result.stderr
    if expected != "fail":
        assert expected in result.stdout
        assert ("--bin hol-guard-runtime" in result.stdout) == configured
    for package in planner.PACKAGES:
        result = run(tests, PACKAGE=package)
        assert (result.returncode == 0) == (expected != "fail"), result.stderr
        if expected != "fail":
            assert expected in result.stdout


def test_stable_repair_tests_tagged_source_and_rejects_source_changes(tmp_path):
    workflows = planner.ROOT / ".github/workflows"
    checks = yaml.safe_load((workflows / "dispat-tests.yml").read_text())
    jobs = yaml.safe_load((workflows / "publish.yml").read_text())["jobs"]
    assert "inputs.release_channel == 'stable'" in jobs["package-tests"]["with"]["stable-version"]
    assert checks[True]["workflow_call"]["outputs"]["stable-sha"]["value"] == "${{ jobs.resolve-stable.outputs.sha }}"
    matrix = checks["jobs"]["test"]
    assert matrix["steps"][0]["with"]["ref"] == "${{ needs.resolve-stable.outputs.sha || inputs.source }}"
    assert "needs.resolve-stable.outputs.repair" in matrix["steps"][-1]["env"]["LEGACY_SHA"]
    resolve = checks["jobs"]["resolve-stable"]["steps"][-1]["run"]
    steps = jobs["build"]["steps"]
    gate = next(step for step in steps if "TESTED_SHA" in step.get("env", {}))
    assert gate["env"]["TESTED_SHA"] == "${{ needs.package-tests.outputs.stable-sha }}"
    assert gate["if"] == "steps.version.outputs.channel == 'stable'"
    assert steps.index(gate) < next(i for i, step in enumerate(steps) if step.get("id") == "projections")

    def git(*args):
        return planner.git(*args, root=tmp_path)

    def commit(subject):
        git(
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            subject,
        )
        return git("rev-parse", "HEAD")

    git("init", "-q", "-b", "main")
    old = commit("first")
    git("tag", "v1.0.0")
    tip = commit("second")
    git("tag", "v1.0.1")
    output = tmp_path / "outputs"

    def run(script, **env):
        return subprocess.run(["bash", "-ec", script], cwd=tmp_path, env=env, capture_output=True, text=True)

    def select(version):
        output.write_text("")
        return run(resolve, GITHUB_OUTPUT=str(output), VERSION=version)

    assert select("1.0.2").returncode == 0
    assert output.read_text().splitlines() == [f"sha={tip}"]
    assert select("1.0.0").returncode == 0
    assert output.read_text().splitlines() == [f"repair={old}", f"sha={old}"]
    assert run(gate["run"], TESTED_SHA=old, SOURCE_SHA=old).returncode != 0
    git("checkout", "--detach", "-q", old)
    assert run(gate["run"], TESTED_SHA=old, SOURCE_SHA=old).returncode == 0
    assert run(gate["run"], TESTED_SHA=tip, SOURCE_SHA=old).returncode != 0
    assert select("1.0.1").returncode != 0
    assert select("invalid").returncode != 0
