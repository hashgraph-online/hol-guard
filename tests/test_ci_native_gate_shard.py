"""The gate shards must be disjoint, complete and never silently empty."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests import native_gate_shard as shard

ROOT = Path(__file__).resolve().parents[1]
ENTRY_ON = shard.ENTRY_ON_FILE.removesuffix("::")


@pytest.mark.parametrize("count", [1, 7, 72])
def test_shards_are_disjoint_and_cover_every_case(count: int) -> None:
    cases = [f"tests/test_gate.py::test_case[{index}]" for index in range(500)]
    shards = [shard.select(cases, index, count, str) for index in range(count)]
    assert sorted(case for selected in shards for case in selected) == sorted(cases)
    assert max(map(len, shards)) - min(map(len, shards)) <= 1
    # Workers may collect in any order and must still agree on the shard.
    assert shard.select(cases[::-1], 0, count, str) == shards[0]


@pytest.mark.parametrize("index", [-1, 3])
def test_an_index_outside_the_gate_is_an_error(index: int) -> None:
    with pytest.raises(ValueError, match="outside"):
        shard.select(["case"], index, 3, str)


def _run(directory: Path, rows: int, index: int, count: int) -> subprocess.CompletedProcess[str]:
    (directory / ENTRY_ON).write_text(
        f"import pytest\n\n@pytest.mark.parametrize('row', range({rows}))\ndef test_row(row):\n    pass\n",
        encoding="utf-8",
    )
    options = ["-q", "-n", "2", "--max-worker-restart", "0", "-p", "no:cacheprovider", "--rootdir", str(directory)]
    return subprocess.run(
        [sys.executable, "-m", "pytest", *options, "-p", "tests.native_gate_shard", ENTRY_ON],
        cwd=directory,
        env={
            **{name: value for name, value in os.environ.items() if not name.startswith("PYTEST_")},
            "PYTHONPATH": str(ROOT),
            "SHARD_INDEX": str(index),
            "SHARD_COUNT": str(count),
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


def test_workers_run_exactly_the_listed_shard(tmp_path: Path) -> None:
    rows, count = shard.MINIMUM_ENTRY_ON_ROWS + 1, 40
    result = _run(tmp_path, rows, 0, count)
    listed = (tmp_path / shard.SHARD_LISTING).read_text(encoding="utf-8").splitlines()
    everything = [f"{ENTRY_ON}::test_row[{row}]" for row in range(rows)]
    assert listed == shard.select(everything, 0, count, str)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"{len(listed)} passed" in result.stdout


@pytest.mark.parametrize(("rows", "index", "count"), [(5, 0, 1), (1001, 1500, 2000), (1001, 3, 3)])
def test_a_truncated_or_empty_shard_fails(tmp_path: Path, rows: int, index: int, count: int) -> None:
    result = _run(tmp_path, rows, index, count)
    assert result.returncode != 0
    assert "passed" not in result.stdout
    assert not (tmp_path / shard.SHARD_LISTING).exists()
