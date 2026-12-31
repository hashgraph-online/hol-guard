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
    others = [len(selected) for index, selected in enumerate(shards) if index != shard.HALF_SHARE]
    assert max(others) - min(others) <= 2
    if count > 1:
        # The shard that also starts the Linux box replays about half as many.
        assert abs(len(shards[shard.HALF_SHARE]) - max(others) / 2) <= 1
    # Workers may collect in any order and must still agree on the shard.
    assert shard.select(cases[::-1], 0, count, str) == shards[0]


@pytest.mark.parametrize("index", [-1, 3])
def test_an_index_outside_the_gate_is_an_error(index: int) -> None:
    with pytest.raises(ValueError, match="outside"):
        shard.select(["case"], index, 3, str)


def _run(
    directory: Path, rows: int, index: int, count: int, others: str = "", workers: int = 2
) -> subprocess.CompletedProcess[str]:
    (directory / ENTRY_ON).write_text(
        f"import pytest\n\n@pytest.mark.parametrize('row', range({rows}))\ndef test_row(row):\n    pass\n{others}",
        encoding="utf-8",
    )
    options = [
        "-q",
        "-n",
        str(workers),
        "--max-worker-restart",
        "0",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(directory),
    ]
    if workers:
        options.extend(["-p", "tests.native_gate_outcomes"])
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
    start = shard.first_turn(f"{ENTRY_ON}::test_row")
    kept = shard.select([str(row) for row in range(rows)], 0, count, str, start)
    assert listed == sorted(f"{ENTRY_ON}::test_row[{row}]" for row in kept)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"{len(listed)} passed" in result.stdout
    assert f"native-gate selected={len(listed)} passed={len(listed)} " in result.stdout


# With one test of 1001 cases, a shard of 2000 that this test's cases do not reach.
EMPTY = next(
    index
    for index in range(2000)
    if not shard.select(range(1001), index, 2000, str, shard.first_turn(f"{ENTRY_ON}::test_row"))
)


@pytest.mark.parametrize(("rows", "index", "count"), [(5, 0, 1), (1001, EMPTY, 2000), (1001, 3, 3)])
def test_a_truncated_or_empty_shard_fails(tmp_path: Path, rows: int, index: int, count: int) -> None:
    result = _run(tmp_path, rows, index, count)
    assert result.returncode != 0
    assert "passed" not in result.stdout
    assert not (tmp_path / shard.SHARD_LISTING).exists()


OTHERS = """
@pytest.mark.parametrize("row", ["a", "b"])
def test_small(row):
    pass

@pytest.mark.parametrize("left", [1, 2, 3])
@pytest.mark.parametrize("right", [1, 2, 3])
def test_product(left, right):
    pass

class TestGroup:
    @pytest.mark.parametrize("row", range(7))
    def test_row(self, row):
        pass

    def test_plain(self):
        pass

def test_plain():
    pass

@pytest.mark.parametrize("row", [])
def test_without_rows(row):
    pass
"""


def test_the_shards_together_run_the_whole_collection_once(tmp_path: Path) -> None:
    rows, count = shard.MINIMUM_ENTRY_ON_ROWS + 1, 4
    listed: list[str] = []
    for index in range(count):
        directory = tmp_path / str(index)
        directory.mkdir()
        result = _run(directory, rows, index, count, OTHERS, workers=0)
        assert result.returncode == 0, result.stdout + result.stderr
        listed += (directory / shard.SHARD_LISTING).read_text(encoding="utf-8").splitlines()
    everything = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "--rootdir", ".", ENTRY_ON],
        cwd=tmp_path / "0",
        env={name: value for name, value in os.environ.items() if not name.startswith("PYTEST_")},
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    collected = [line for line in everything.stdout.splitlines() if "::" in line]
    assert len(collected) == rows + 2 + 9 + 7 + 3
    assert sorted(listed) == sorted(collected)
