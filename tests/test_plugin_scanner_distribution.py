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
