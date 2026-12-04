"""Run the validation appropriate for an ordinary Python-only pull request."""

from __future__ import annotations

import os
import py_compile
import subprocess
import sys
from pathlib import Path


def _changed_files(root: Path, base: str, head: str) -> list[str]:
    output = subprocess.check_output(
        ["git", "-C", str(root), "diff", "-z", "--name-only", "--diff-filter=d", base, head, "--", "src", "tests"],
    )
    return [path.decode() for path in output.split(b"\0") if path]


def _tests_for_sources(root: Path, sources: list[str]) -> list[str]:
    selected: set[str] = set()
    for path in sources:
        stem = Path(path).stem
        selected.update(str(candidate.relative_to(root)) for candidate in (root / "tests").glob(f"test_*{stem}*.py"))
    return sorted(selected)


def _run_pytest(root: Path, files: list[str]) -> None:
    command = [sys.executable, "-m", "pytest", "-q", "--tb=short"]
    if files:
        command.extend(files)
    subprocess.run(command, cwd=root, check=True)


def main() -> int:
    root = Path.cwd()
    base = os.environ["BASE_SHA"]
    head = os.environ.get("GITHUB_SHA", "HEAD")
    changed = _changed_files(root, base, head)
    if not changed:
        raise RuntimeError("python-focused lane received no Python changes")
    source_files = [path for path in changed if path.startswith("src/") and path.endswith(".py")]
    test_files = [path for path in changed if path.startswith("tests/") and path.endswith(".py")]
    for path in source_files:
        py_compile.compile(str(root / path), doraise=True)
    targets = sorted(set(test_files) | set(_tests_for_sources(root, source_files)))
    if not targets:
        raise RuntimeError("no focused tests map to the changed Python sources")
    _run_pytest(root, targets)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
