"""CI test lists must name files that exist: pytest stops before running anything otherwise."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# A test file named as a path under tests/. Globs and longer paths that only end in tests/ do not match.
TEST_PATH = re.compile(r"(?<![\w./-])tests/[\w./-]*test_\w+\.py")


def _lists() -> list[Path]:
    github = ROOT / ".github"
    return [
        ROOT / "ci" / "native_runtime" / "regression-tests.txt",
        *sorted(github.rglob("*.yml")),
        *sorted(github.rglob("*.yaml")),
    ]


def test_every_listed_test_file_exists() -> None:
    named = [(path, name) for path in _lists() for name in TEST_PATH.findall(path.read_text(encoding="utf-8"))]

    assert named, "no test files found in the CI lists"
    missing = sorted(
        {f"{path.relative_to(ROOT).as_posix()}: {name}" for path, name in named if not (ROOT / name).is_file()}
    )
    assert not missing, "CI lists name test files that do not exist:\n" + "\n".join(missing)
