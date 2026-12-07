"""plugin-scanner is a thin distribution that depends on the matching hol-guard release."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_plugin_scanner_dist.py"


def _load_builder():
    spec = importlib.util.spec_from_file_location("build_plugin_scanner_dist", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_staged_project_pins_the_matching_guard_release(tmp_path: Path) -> None:
    builder = _load_builder()
    guard = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]

    staged = builder.stage(ROOT, tmp_path / "plugin-scanner")
    project = tomllib.loads((staged / "pyproject.toml").read_text(encoding="utf-8"))

    assert project["project"]["name"] == "plugin-scanner"
    assert project["project"]["version"] == guard["version"]
    assert project["project"]["dependencies"] == [f"hol-guard=={guard['version']}"]
    assert project["project"]["scripts"] == {
        "plugin-scanner": "codex_plugin_scanner.cli:main",
        "plugin-ecosystem-scanner": "codex_plugin_scanner.cli:main",
    }
    assert project["tool"]["hatch"]["build"]["targets"]["wheel"] == {
        "bypass-selection": True,
        "core-metadata-version": "2.4",
    }
    assert sorted(path.name for path in staged.iterdir()) == ["LICENSE", "README.md", "pyproject.toml"]


def test_staging_refuses_an_existing_directory(tmp_path: Path) -> None:
    builder = _load_builder()
    with pytest.raises(FileExistsError):
        builder.stage(ROOT, tmp_path)


def test_metadata_rejects_text_that_would_break_the_toml() -> None:
    builder = _load_builder()
    with pytest.raises(ValueError):
        builder._quote('bad"value')


def test_release_build_uses_the_thin_scanner_distribution() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["build"]["steps"]
    step = next(step for step in steps if step.get("name") == "Build scanner package (plugin-scanner)")
    assert "scripts/build_plugin_scanner_dist.py" in step["run"]
    assert 'name = "plugin-scanner"' not in step["run"]


def test_scanner_extras_forward_to_the_matching_guard_extras(tmp_path: Path) -> None:
    builder = _load_builder()
    guard = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version = guard["version"]

    staged = builder.stage(ROOT, tmp_path / "plugin-scanner")
    extras = tomllib.loads((staged / "pyproject.toml").read_text(encoding="utf-8"))["project"]["optional-dependencies"]

    assert extras["cisco"] == [f"hol-guard[cisco]=={version}"]
    assert "dev" not in extras
    assert set(extras) == set(guard["optional-dependencies"]) - {"dev"}


def test_coverage_manifest_check_runs_only_on_guard_wheels() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["build"]["steps"]
    step = next(step for step in steps if step.get("name") == "Verify distributions")
    assert "for wheel in dist/hol_guard-*.whl; do" in step["run"]
    assert "for wheel in dist/*.whl; do" not in step["run"]


def test_stable_scanner_upload_waits_for_the_guard_release() -> None:
    text = (ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
    assert "GUARD_QUOTA_BLOCKED: ${{ steps.pypi_quota.outputs.blocked }}\n        run: |\n" in text
    assert "the hol-guard release it requires was deferred" in text


def test_action_installs_the_pinned_guard_wheel_for_thin_scanner_releases() -> None:
    action = (ROOT / "action" / "action.yml").read_text(encoding="utf-8")
    assert 'GUARD_SHA256_FILE="$GITHUB_ACTION_PATH/guard-sha256.txt"' in action
    assert '"hol-guard==${SCANNER_VERSION}"' in action
    assert "--platform any" in action
    assert 'echo "Downloaded hol-guard wheel SHA256 does not match guard-sha256.txt."' in action
    assert '"$GUARD_WHEEL_PATH"; then' in action
    guard_install = action.index('python3 -P -m pip install --no-deps "$GUARD_WHEEL_PATH"')
    scanner_install = action.index('python3 -P -m pip install --no-deps "$WHEEL_PATH"')
    assert guard_install < scanner_install

    publish = (ROOT / ".github/workflows/publish-action-repo.yml").read_text(encoding="utf-8")
    assert "> guard-sha256.txt" in publish
    assert publish.count("scanner-sha256.txt guard-sha256.txt cisco-version.txt") == 2
