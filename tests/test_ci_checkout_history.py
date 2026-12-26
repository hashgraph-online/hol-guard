"""Narrow Git fetches must preserve trusted comparisons and complete analysis history."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

from scripts.ci.plan_changes import plan
from scripts.ci.pr_merge_base import comparison_base

ROOT = Path(__file__).resolve().parents[1]
FETCH_HISTORY = ROOT / "scripts/ci/fetch_analysis_history.sh"


def git(root: Path, *arguments: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *arguments], text=True, timeout=30).strip()


def commit(root: Path, path: str, content: str) -> str:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    git(root, "add", path)
    git(root, "commit", "-qm", path)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    origin = tmp_path / "origin"
    origin.mkdir()
    git(origin, "init", "-q", "-b", "main")
    git(origin, "config", "user.name", "CI regression")
    git(origin, "config", "user.email", "ci@example.invalid")
    git(origin, "config", "commit.gpgsign", "false")
    root = commit(origin, "module.py", "VALUE = 1\n")
    commit(origin, "scripts/ci/plan_changes.py", "TRUSTED = True\n")
    for index in range(4):
        common = commit(origin, "history.txt", f"{index}\n")
    git(origin, "checkout", "-qb", "contributor")
    commit(origin, "module.py", "VALUE = 2\n")
    head = commit(origin, "scripts/ci/plan_changes.py", "TRUSTED = False\n")
    git(origin, "checkout", "-q", "main")
    for index in range(3):
        base = commit(origin, "main.txt", f"{index}\n")
    git(origin, "checkout", "-qb", "unrelated", root)
    unrelated = commit(origin, "unrelated.txt", "Not needed for the analyzed revision.\n")
    git(origin, "tag", "unrelated-tag")
    git(origin, "checkout", "-q", "main")
    return origin, common, base, head, unrelated


@pytest.mark.parametrize("source", ["main", "contributor"])
@pytest.mark.parametrize("initial_depth", [1, None])
def test_analysis_fetch_preserves_blame_and_merge_base_without_unrelated_refs(history, tmp_path, source, initial_depth):
    origin, common, base, head, unrelated = history
    sha = base if source == "main" else head
    control, candidate = tmp_path / "control", tmp_path / "candidate"
    git(tmp_path, "clone", "-q", origin.as_uri(), str(control))
    git(control, "checkout", "-q", sha)
    arguments = ["clone", "-q", "--no-tags", "--single-branch", "--branch", source]
    if initial_depth:
        arguments += ["--depth", str(initial_depth)]
    git(tmp_path, *arguments, origin.as_uri(), str(candidate))
    subprocess.run(
        ["bash", str(FETCH_HISTORY)],
        cwd=candidate,
        env={**os.environ, "GITHUB_SHA": sha},
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert git(candidate, "rev-parse", "HEAD") == sha
    assert git(candidate, "rev-parse", "--is-shallow-repository") == "false"
    assert git(candidate, "rev-parse", "origin/main") == base
    assert git(candidate, "merge-base", "HEAD", "origin/main") == (base if source == "main" else common)
    assert git(candidate, "rev-list", "HEAD") == git(control, "rev-list", "HEAD")
    assert "origin/unrelated" not in git(candidate, "branch", "-r")
    assert git(candidate, "tag") == ""
    assert unrelated not in git(candidate, "rev-list", "--all").splitlines()
    paths = git(control, "ls-files").splitlines()
    assert paths == git(candidate, "ls-files").splitlines()
    for path in paths:
        assert (control / path).read_bytes() == (candidate / path).read_bytes()
        assert git(candidate, "blame", "--porcelain", "HEAD", "--", path) == git(
            control, "blame", "--porcelain", "HEAD", "--", path
        )


@pytest.mark.parametrize("depth", [1, 2])
def test_two_merge_parent_depth_preserves_trusted_planner_and_exact_diff(history, tmp_path, depth):
    origin, _, base, head, _ = history
    git(origin, "merge", "--no-ff", "-qm", "PR merge", "contributor")
    merge = git(origin, "rev-parse", "HEAD")
    checkout = tmp_path / "merge"
    git(tmp_path, "clone", "-q", "--no-tags", "--depth", str(depth), origin.as_uri(), str(checkout))
    assert git(checkout, "rev-parse", "--is-shallow-repository") == "true"
    if depth == 1:
        with pytest.raises(ValueError, match="expected two-parent PR merge"):
            comparison_base(head, merge, root=checkout)
        return
    assert comparison_base(head, merge, root=checkout) == base
    assert git(checkout, "rev-list", "--count", "HEAD") == "3"
    assert git(checkout, "show", f"{base}:scripts/ci/plan_changes.py") == "TRUSTED = True"
    assert git(checkout, "show", f"{head}:scripts/ci/plan_changes.py") == "TRUSTED = False"
    assert plan(base, head, root=checkout) == plan(base, head, root=origin)


@pytest.mark.parametrize(
    ("stem", "native_test"),
    [
        ("detect", None),
        ("detect", "test_native_sample_detect.py"),
        ("types", "test_guard_package_intent_typescript.py"),
        ("opencode", "test_opencode_adapter.py"),
        ("opencode", "test_opencode_config_lock.py"),
        ("opencode", "test_opencode_native_bridge.py"),
        ("opencode", "test_opencode_pretool.py"),
        ("opencode", "test_opencode_pretool_description.py"),
        ("opencode", "test_opencode_v2_refresh.py"),
    ],
)
def test_python_plan_requires_platform_when_a_matched_test_uses_native_runtime(history, stem, native_test):
    origin, *_ = history
    source = f"src/sample/{stem}.py"
    commit(origin, source, "VALUE = 1\n")
    commit(origin, f"tests/test_sample_{stem}.py", "")
    if native_test:
        commit(origin, f"tests/{native_test}", "")
    base = git(origin, "rev-parse", "HEAD")
    head = commit(origin, source, "VALUE = 2\n")

    result = plan(base, head, root=origin)

    assert result.changed == [source]
    assert result.platform_required is (native_test is not None)


@pytest.mark.parametrize("changed", ["tests/test_sample_report.py", "src/codex_plugin_scanner/sample_report.py"])
@pytest.mark.parametrize(
    ("test_body", "native"),
    [
        ("from .native_runtime_fixtures import native_hook_force\n", True),
        ("from .native_runtime_fixtures import (\n    native_hook_force,\n)\n", True),
        ('import pytest\n\npytestmark = pytest.mark.usefixtures("native_hook_force")\n', True),
        ("def test_report(native_hook_force):\n    pass\n", True),
        ('SOURCE = "from .native_runtime_fixtures import native_hook_force"\n', False),
        ("VALUE = 1  # native_hook_force\n", False),
    ],
)
def test_python_plan_requires_platform_when_a_test_to_run_needs_the_native_runtime(history, changed, test_body, native):
    origin, *_ = history
    commit(origin, "tests/test_sample_report.py", test_body)
    if changed.startswith("src/"):
        commit(origin, changed, "VALUE = 1\n")
    base = git(origin, "rev-parse", "HEAD")
    head = commit(origin, changed, (origin / changed).read_text(encoding="utf-8") + "EXTRA = 1\n")

    result = plan(base, head, root=origin)

    assert result.changed == [changed]
    assert result.platform_required is native


@pytest.mark.parametrize("sha", ["main", "--all", "A" * 40, "a" * 39, "a" * 40 + "\n", "f" * 40])
def test_analysis_fetch_rejects_invalid_or_mismatched_source(history, sha):
    origin, _, base, _, _ = history
    result = subprocess.run(
        ["bash", str(FETCH_HISTORY)],
        cwd=origin,
        env={**os.environ, "GITHUB_SHA": sha},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert git(origin, "rev-parse", "HEAD") == base


def test_ci_fetches_only_the_history_required_by_each_consumer():
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    planner = workflow["jobs"]["plan"]["steps"]
    assert planner[0]["with"]["fetch-depth"] == 2
    assert planner[0]["with"]["persist-credentials"] is False
    sonar = workflow["jobs"]["sonar"]["steps"]
    assert sonar[0]["with"]["fetch-depth"] == 1
    assert sonar[0]["with"]["persist-credentials"] is False
    assert sonar[1]["with"] == sonar[0]["with"]
    assert sonar[2]["run"] == "bash scripts/ci/fetch_analysis_history.sh"
    assert sonar[3]["uses"] == "./.github/actions/ci-job-sonar"


@pytest.mark.parametrize(
    ("name", "limit", "seconds"),
    [
        # People wait on this one, so a download that only trickles is dropped as
        # well. The cache warmer has to run the very same steps.
        ("ci", "1000000", "20"),
        ("native-ci-cache-warm", "1000000", "20"),
        ("protection-stop-change", "1000000", "20"),
        ("pull-request-compiler-state", "1000", "45"),
        ("publish", "1000", "45"),
    ],
)
def test_every_checkout_gives_up_on_a_stalled_download(name: str, limit: str, seconds: str) -> None:
    """Without a limit, Git waits on a stalled download until the job times out."""
    jobs = yaml.safe_load((ROOT / f".github/workflows/{name}.yml").read_text(encoding="utf-8"))["jobs"]
    checkouts = [
        step
        for job in jobs.values()
        for step in job.get("steps", [])
        if step.get("uses", "").startswith("actions/checkout@")
    ]
    assert checkouts
    for step in checkouts:
        # A sparse checkout downloads its files after the action's own retries are
        # over, so only a silent download is dropped there.
        # The last try of a job waits for a slow download too.
        patient = "sparse-checkout" in step.get("with", {}) or step.get("if", "").endswith(".outcome == 'failure'")
        expected = ("1000", "45") if patient else (limit, seconds)
        assert (step["env"]["GIT_HTTP_LOW_SPEED_LIMIT"], step["env"]["GIT_HTTP_LOW_SPEED_TIME"]) == expected
        assert len(step["env"]) == 2


@pytest.mark.parametrize("name", ["ci", "native-ci-cache-warm", "protection-stop-change"])
def test_a_download_that_stays_slow_delays_a_job_but_does_not_fail_it(name: str) -> None:
    """Slow connections come together, so all three quick tries can meet one."""
    jobs = yaml.safe_load((ROOT / f".github/workflows/{name}.yml").read_text(encoding="utf-8"))["jobs"]
    strict = 0
    for job in jobs.values():
        steps = job.get("steps", [])
        for index, step in enumerate(steps):
            if step.get("env", {}).get("GIT_HTTP_LOW_SPEED_LIMIT") != "1000000":
                continue
            strict += 1
            again = steps[index + 1]
            assert step["continue-on-error"] is True
            assert again["if"] == f"steps.{step['id']}.outcome == 'failure'"
            # The last try decides the job, and it checks out the very same thing.
            assert "continue-on-error" not in again
            assert (again["uses"], again["with"]) == (step["uses"], step["with"])
            assert again["env"] == {"GIT_HTTP_LOW_SPEED_LIMIT": "1000", "GIT_HTTP_LOW_SPEED_TIME": "45"}
    assert strict


def test_a_stalled_program_download_is_started_again() -> None:
    """The jobs that fan out most must not wait minutes on one slow artifact download."""
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    for job in ("native-gates", "coverage"):
        steps = jobs[job]["steps"]
        first = next(index for index, step in enumerate(steps) if step.get("id") == "evaluators")
        download, again = steps[first], steps[first + 1]
        assert (download["timeout-minutes"], download["continue-on-error"]) == (1, True)
        # The second try is the last one, and its failure fails the job.
        assert again["if"] == "steps.evaluators.outcome == 'failure'"
        assert "continue-on-error" not in again
        assert again["timeout-minutes"] == 5
        assert (again["uses"], again["with"]) == (download["uses"], download["with"])
