"""CI test lists must name files that exist: pytest stops before running anything otherwise."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# A test file named as a path under tests/. Globs and longer paths that only end in tests/ do not match.
TEST_PATH = re.compile(r"(?<![\w./-])tests/[\w./-]*test_\w+\.py")
SCRIPT_MODULE = re.compile(r"(?<![\w-])-m (scripts(?:\.\w+)+)")


def _lists() -> list[Path]:
    github = ROOT / ".github"
    return [
        ROOT / "ci" / "native_runtime" / "regression-tests.txt",
        *sorted(github.rglob("*.yml")),
        *sorted(github.rglob("*.yaml")),
    ]


def _runners(lists: list[Path]) -> list[Path]:
    """Script modules a workflow runs, which may name test files of their own."""
    modules = {name for path in lists for name in SCRIPT_MODULE.findall(path.read_text(encoding="utf-8"))}
    return sorted(ROOT / f"{name.replace('.', '/')}.py" for name in modules)


def test_every_listed_test_file_exists() -> None:
    lists = _lists()
    sources = [*lists, *_runners(lists)]
    named = [(path, name) for path in sources for name in TEST_PATH.findall(path.read_text(encoding="utf-8"))]

    assert named, "no test files found in the CI lists"
    missing = sorted(
        {f"{path.relative_to(ROOT).as_posix()}: {name}" for path, name in named if not (ROOT / name).is_file()}
    )
    assert not missing, "CI lists name test files that do not exist:\n" + "\n".join(missing)
