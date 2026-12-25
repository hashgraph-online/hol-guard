"""Contract checks for the pull-request TestPyPI canary workflow."""

import ast
import fnmatch
import subprocess
from pathlib import Path

import tomllib
import yaml

from tests.release_workflow_helpers import native_wheel_job

ROOT = Path(__file__).resolve().parents[1]
PUBLISH_PR_PATHS = [
    "**",
    "!tests/**",
    "!docs/**",
    "!fuzzers/**",
    "!**/*.md",
    "!.github/workflows/**",
    ".github/workflows/publish.yml",
    ".github/workflows/dispat-tests.yml",
    ".github/workflows/release-native-prepare.yml",
    ".github/workflows/release-native-wheel.yml",
    "README.md",
    "distributions/plugin-scanner/**",
    "src/**",
    "scripts/**",
    "rust/**",
    "contracts/**",
    "contributions/**",
    "docs/guard/contracts/guard-cloud-review.md",
    "tests/__init__.py",
    "tests/guard_command_corpus*.py",
    "tests/harness_attribution_env.py",
    "tests/native_command_effect_batch.py",
    "tests/native_command_test_support.py",
    "tests/native_guard_home_key.py",
    "tests/native_github_offline.py",
    "tests/fixtures/**",
    "tests/dockerlabs/**",
]


def _publish_runs_for(path: str) -> bool:
    """Evaluate GitHub's ordered include/exclude path filter for one file."""
    selected = False
    for pattern in PUBLISH_PR_PATHS:
        negated = pattern.startswith("!")
        glob = pattern[1:] if negated else pattern
        if glob.endswith("/**"):
            matched = path.startswith(glob[:-2])
        elif glob.startswith("**/"):
            matched = fnmatch.fnmatch(path.rsplit("/", 1)[-1], glob[3:])
        else:
            matched = glob == "**" or fnmatch.fnmatch(path, glob)
        if matched:
            selected = not negated
    return selected


def _canary_test_modules() -> set[str]:
    pending = ["tests.guard_command_corpus_runner"]
    for script in ("scripts/run_installed_canary.py", "scripts/run_installed_native_corpus.py"):
        for node in ast.walk(ast.parse((ROOT / script).read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("tests"):
                pending.append(node.module)
    seen: set[str] = set()
    while pending:
        module = pending.pop()
        path = ROOT / (module.replace(".", "/") + ".py")
        if module in seen or not path.exists():
            continue
        seen.add(module)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("tests"):
                pending.append(node.module)
            elif isinstance(node, ast.Import):
                pending.extend(alias.name for alias in node.names if alias.name.startswith("tests"))
    return {module.replace(".", "/") + ".py" for module in seen}


def test_publish_path_filter_keeps_every_shipped_and_canary_input() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    hatch = pyproject["tool"]["hatch"]["build"]
    shipped = [*hatch["targets"]["sdist"]["only-include"], *hatch["targets"]["wheel"]["force-include"]]
    probes = {
        "rust/crates/guard-runtime/src/agent_safety_guidance.md",
        "tests/__init__.py",
        "tests/fixtures/guard-command-corpus/seed-manifest.json",
        "tests/dockerlabs/command-extension-analytics/package.json",
        *_canary_test_modules(),
    }
    for entry in shipped:
        probes.add(entry if (ROOT / entry).is_file() else f"{entry}/README.md")
    missing = sorted(path for path in probes if not _publish_runs_for(path))
    assert missing == []
    for skipped in ("tests/test_cli.py", "docs/guard/overview.md", "fuzzers/fuzz_policy.py", "CHANGELOG.md"):
        assert not _publish_runs_for(skipped)


def test_native_pr_base_wheel_rebuild_has_uv_available() -> None:
    steps = native_wheel_job()["steps"]
    rebuild_index = next(
        index
        for index, step in enumerate(steps)
        if step.get("name") == "Rebuild Guard base wheel after projection regeneration"
    )
    rebuild = steps[rebuild_index]
    assert "if" not in rebuild
    assert "uv build" in rebuild["run"]
    setup = next(step for step in steps[:rebuild_index] if step.get("uses", "").startswith("astral-sh/setup-uv@"))
    assert "if" not in setup
    assert setup["with"]["version"] == "0.9.26"


def test_pr_canary_requires_maintainer_opt_in_for_same_repository_prs() -> None:
    workflow_path = ROOT / ".github/workflows/publish.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))

    assert workflow[True]["pull_request"] == {
        "branches": ["main", "release/3.0", "release/3.2"],
        "types": ["opened", "synchronize", "reopened", "labeled"],
        "paths": PUBLISH_PR_PATHS,
    }
    assert workflow["permissions"] == {"contents": "read", "pull-requests": "read"}
    job = workflow["jobs"]["publish-testpypi"]
    assert job["permissions"] == {"contents": "read", "id-token": "write"}
    assert "vars.PR_CANARY_PUBLISHING_ENABLED == 'true'" in job["if"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in job["if"]
    assert "vars.PR_CANARY_PUBLISHING_ENABLED == 'true'" in job["if"]
    assert "contains(github.event.pull_request.labels.*.name, 'publish-testpypi-canary')" in job["if"]
    installed_job = workflow["jobs"]["pr-installed-canary"]
    assert "vars.PR_CANARY_PUBLISHING_ENABLED == 'true'" in installed_job["if"]
    assert "contains(github.event.pull_request.labels.*.name, 'publish-testpypi-canary')" in installed_job["if"]
    assert job["environment"] == "testpypi"
    assert "github.event_name == 'pull_request'" in job["if"]
    assert (
        "github.event.action != 'labeled' || github.event.label.name == 'publish-testpypi-canary'"
        in workflow["jobs"]["build"]["if"]
    )
    publish_step = next(
        step
        for step in job["steps"]
        if isinstance(step, dict) and step.get("uses") == "./.publisher/.github/actions/dispat-pypi"
    )
    assert "password" not in publish_step.get("with", {})
    assert "token" not in publish_step.get("with", {})
    assert "username" not in publish_step.get("with", {})
    assert any(
        step.get("name") == "Keep only the Guard canary distribution" for step in job["steps"] if isinstance(step, dict)
    )
    assert "rm -f dist/plugin_scanner-* dist/plugin-scanner-*" in (ROOT / ".github/workflows/publish.yml").read_text(
        encoding="utf-8"
    )


def test_pr_canary_builds_a_unique_pep440_dev_release() -> None:
    workflow_path = ROOT / ".github/workflows/publish.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")

    assert "def pair(left: int, right: int) -> int:" in workflow_text
    assert "pair(pair(int(os.environ['PR_NUMBER']), int(os.environ['GITHUB_RUN_NUMBER']))" in workflow_text
    assert "scripts/sync_repo_version.py --version" in workflow_text
    assert "python -m build" in workflow_text
    assert "twine check dist/*" in workflow_text
    assert "registry: testpypi" in workflow_text
    assert "https://test.pypi.org/legacy/" in (ROOT / "scripts/release/dispat_publish.py").read_text()
    assert "TestPyPI canary" in workflow_text
    assert "uv tool install --force --index https://pypi.org/simple" in workflow_text
    assert "--extra-index-url" not in workflow_text


def test_canary_uses_pinned_testpypi_action_only_on_pre_dispat_bases(tmp_path) -> None:
    jobs = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text())["jobs"]
    steps = jobs["publish-testpypi"]["steps"]
    selector = next(step for step in steps if step.get("id") == "canary-publisher")
    assert steps[0]["with"]["ref"] == "${{ github.event.pull_request.base.sha || github.sha }}"
    assert steps.index(selector) < next(
        i for i, step in enumerate(steps) if "download-artifact" in step.get("uses", "")
    )
    legacy = next(step for step in steps if step.get("uses", "").startswith("pypa/gh-action-pypi-publish@"))
    assert legacy["uses"] == "pypa/gh-action-pypi-publish@cef221092ed1bacb1cc03d23a2d87d1d172e277b"
    assert legacy["with"] == {"repository-url": "https://test.pypi.org/legacy/"}
    assert legacy["if"] == "steps.canary-publisher.outputs.mode == 'legacy'"
    native = next(step for step in steps if step.get("uses", "").endswith("/dispat-pypi"))
    assert native["if"] == "steps.canary-publisher.outputs.mode == 'dispat'"

    output = tmp_path / "outputs"

    def select():
        output.write_text("")
        result = subprocess.run(["bash", "-ec", selector["run"]], cwd=tmp_path, env={"GITHUB_OUTPUT": str(output)})
        return result.returncode, output.read_text().strip()

    base = tmp_path / ".publisher"
    base.mkdir()
    assert select() == (0, "mode=legacy")
    (base / "dispat.yaml").touch()
    assert select() == (1, "")
    action = tmp_path / native["uses"] / "action.yml"
    action.parent.mkdir(parents=True)
    action.touch()
    assert select() == (0, "mode=dispat")
