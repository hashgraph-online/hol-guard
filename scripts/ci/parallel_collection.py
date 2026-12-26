#!/usr/bin/env python3
"""Collect the whole pytest suite in several processes and merge the result.

Every process walks all of tests/ and ignores the files the others own. A file
that no process owns is therefore collected by all of them and fails the merge
as a duplicate, so none can go missing. Naming the owned files on the command
line instead makes pytest search the directory again for each one.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

Markers = dict[str, tuple[str, ...]]
MAX_WORKERS = 4
WORKER_TIMEOUT_SECONDS = 300


def discover_test_files(root: Path) -> list[str]:
    """List the files that match the project's python_files pattern."""
    return sorted(path.relative_to(root).as_posix() for path in (root / "tests").rglob("test_*.py") if path.is_file())


def split_files(root: Path, files: Sequence[str], count: int) -> list[list[str]]:
    """Balance files by size, which follows import and parametrization cost closely enough."""
    groups: list[list[str]] = [[] for _ in range(max(1, min(count, len(files))))]
    loads = [0] * len(groups)
    for path in sorted(files, key=lambda item: (-(root / item).stat().st_size, item)):
        index = min(range(len(groups)), key=lambda item: (loads[item], item))
        groups[index].append(path)
        loads[index] += (root / path).stat().st_size
    return [sorted(group) for group in groups if group]


def merge_markers(parts: Sequence[Mapping[str, Sequence[str]]]) -> Markers:
    merged: Markers = {}
    for part in parts:
        for node_id, markers in part.items():
            if node_id in merged:
                raise RuntimeError(f"pytest collected a test in two processes: {node_id}")
            merged[node_id] = tuple(markers)
    if not merged:
        raise RuntimeError("pytest collected no tests")
    return merged


def require_invariants(node_ids: Sequence[str]) -> None:
    """Apply --validate-test-invariants to the merged suite; no single process sees all of it."""
    from tests.guard_test_invariants import TEST_INVARIANTS

    functions = {node_id.split("[", maxsplit=1)[0] for node_id in node_ids}
    missing = [
        f"{invariant.invariant_id} ({invariant.selector})"
        for invariant in TEST_INVARIANTS
        if invariant.selector not in functions
    ]
    if missing:
        raise RuntimeError(f"Protected test invariants are missing from collection: {', '.join(missing)}")


def collect_markers(root: Path, *, workers: int | None = None) -> Markers:
    """Return every collected node id with its marker names, or fail on any collection error."""
    count = workers or min(MAX_WORKERS, os.cpu_count() or 1)
    groups = split_files(root, discover_test_files(root), count)
    with tempfile.TemporaryDirectory(prefix="pytest-collection-") as temporary:
        running: list[tuple[subprocess.Popen[bytes], Path, Path]] = []
        try:
            for index in range(len(groups)):
                others = [path for other, group in enumerate(groups) if other != index for path in group]
                listing = Path(temporary) / f"ignored-{index}.json"
                output = Path(temporary) / f"nodes-{index}.json"
                log = Path(temporary) / f"log-{index}.txt"
                listing.write_text(json.dumps(others), encoding="utf-8")
                command = [sys.executable, str(Path(__file__).resolve()), str(root), str(listing), str(output)]
                with log.open("wb") as stream:
                    process = subprocess.Popen(command, cwd=root, stdout=stream, stderr=subprocess.STDOUT)
                running.append((process, output, log))
            for process, _, log in running:
                if process.wait(timeout=WORKER_TIMEOUT_SECONDS):
                    details = log.read_text(encoding="utf-8", errors="replace")[-16000:]
                    raise RuntimeError(f"pytest collection failed with exit code {process.returncode}\n{details}")
        finally:
            for process, _, _ in running:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        merged = merge_markers(
            [cast(dict[str, list[str]], json.loads(output.read_text(encoding="utf-8"))) for _, output, _ in running]
        )
    require_invariants(list(merged))
    return merged


def main(argv: Sequence[str]) -> int:
    """Collect everything but the listed files and write the node ids and markers."""
    from scripts.ci.test_inventory import collect_test_items

    root, listing, output = (Path(argument) for argument in argv)
    ignored = cast(list[str], json.loads(listing.read_text(encoding="utf-8")))
    # One process may own only files without tests. The merged result may not be empty.
    items = collect_test_items(root, ignored=ignored, allow_empty=True)
    collected = {item.nodeid: [marker.name for marker in item.iter_markers()] for item in items}
    if len(collected) != len(items):
        raise RuntimeError("pytest collected the same test twice")
    output.write_text(json.dumps(collected), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
