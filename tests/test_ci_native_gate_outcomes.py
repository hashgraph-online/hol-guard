"""Controls for the native shard's execution check, with no native binary."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from tests.native_gate_outcomes import GateOutcomes


@pytest.mark.parametrize(
    ("plans", "calls"),
    [
        ([], []),
        ([["a", "b"]], ["a"]),
        ([["a", "b"]], ["a", "a"]),
        ([["a"]], ["a", "a"]),
        ([["a"]], ["a", "b"]),
        ([["a", "a"]], ["a"]),
        ([["a"], ["b"]], ["b"]),
    ],
)
def test_inconsistent_results_fail_a_green_session(plans: list[list[str]], calls: list[str]) -> None:
    gate = GateOutcomes()
    for plan in plans:
        gate.pytest_xdist_node_collection_finished(plan)
    gate.calls.update(calls)
    session = Mock(exitstatus=pytest.ExitCode.OK)
    gate.pytest_sessionfinish(session)
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED


def test_preserves_interrupted_session() -> None:
    session = Mock(exitstatus=pytest.ExitCode.INTERRUPTED)
    GateOutcomes().pytest_sessionfinish(session)
    assert session.exitstatus == pytest.ExitCode.INTERRUPTED


@pytest.mark.parametrize("workers", [0, 2])
@pytest.mark.parametrize("skip", [False, True])
def test_gate_requires_calls_and_counts_known_gaps(tmp_path: Path, workers: int, skip: bool) -> None:
    root = Path(__file__).resolve().parents[1]
    test = tmp_path / "test_gate.py"
    test.write_text(
        "import pytest\n"
        "@pytest.mark.parametrize('value', ['private-parameter'])\n"
        "def test_success(value): pass\n"
        "def test_gap(): pytest.xfail('known gap')\n"
        f"@pytest.mark.skipif({skip}, reason='unavailable')\n"
        "def test_required(): pass\n",
        encoding="utf-8",
    )
    env = {**os.environ, "PYTHONPATH": str(root), "PYTEST_ADDOPTS": "", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    env.pop("PYTEST_PLUGINS", None)
    args = [sys.executable, "-m", "pytest", "-q", "--noconftest", "-p", "tests.native_gate_outcomes"]
    if workers:
        args.extend(["-p", "xdist.plugin", "-n", str(workers), "--dist", "worksteal"])
    result = subprocess.run([*args, test.name], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    output = result.stdout + result.stderr
    assert result.returncode == (1 if skip else 0), output
    expected = f"native-gate selected=3 passed={2 - skip} xfailed=1 skipped={int(skip)} missing={int(skip)}"
    assert output.count(expected) == 1, output
    assert "private-parameter" not in output
