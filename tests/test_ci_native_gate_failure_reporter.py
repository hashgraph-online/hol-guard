"""The native-gate failure breadcrumb is immediate, bounded and redacted."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Literal, cast
from unittest.mock import Mock

import pytest

from tests import native_gate_failure_reporter as reporter

ROOT = Path(__file__).resolve().parents[1]


def _report(nodeid: str, when: str = "call", *, failed: bool = True) -> pytest.TestReport:
    return pytest.TestReport(
        nodeid,
        ("synthetic.py", 0, "test_synthetic"),
        {},
        "failed" if failed else "passed",
        "synthetic private traceback" if failed else None,
        cast("Literal['setup', 'call', 'teardown']", when),
        sections=[("Captured stdout", "synthetic private output")],
    )


def test_failure_breadcrumb_has_only_hash_and_fixed_phase(capsys: pytest.CaptureFixture[str]) -> None:
    control = reporter.GateFailureReporter()
    nodeid = "synthetic.py::test_synthetic[synthetic-private-parameter]"
    digest = hashlib.sha256(nodeid.encode()).hexdigest()
    control.pytest_runtest_logreport(_report(nodeid, failed=False))
    control.pytest_runtest_logreport(_report(nodeid, "unknown"))
    for phase in ("setup", "call", "teardown"):
        control.pytest_runtest_logreport(_report(nodeid, phase))
        control.pytest_runtest_logreport(_report(nodeid, phase))
    assert capsys.readouterr().out.splitlines() == [
        f"native-gate-failure sha256={digest} phase={phase}" for phase in ("setup", "call", "teardown")
    ]


def test_failure_breadcrumb_is_bounded(capsys: pytest.CaptureFixture[str]) -> None:
    control = reporter.GateFailureReporter()
    for index in range(reporter._MAX_FAILURES + 100):
        control.pytest_runtest_logreport(_report(f"synthetic.py::test_synthetic[{index}]"))
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == reporter._MAX_FAILURES + 1
    assert lines[-1] == "native-gate-failure further-identities-suppressed"
    assert len(control._reported) == reporter._MAX_FAILURES


def test_only_the_controller_registers_the_reporter() -> None:
    manager = Mock()
    reporter.pytest_configure(cast("pytest.Config", SimpleNamespace(pluginmanager=manager, workerinput={})))
    manager.register.assert_not_called()
    reporter.pytest_configure(cast("pytest.Config", SimpleNamespace(pluginmanager=manager)))
    manager.register.assert_called_once()
    plugin, name = manager.register.call_args.args
    assert isinstance(plugin, reporter.GateFailureReporter)
    assert name == "native-gate-failure-controller"


@pytest.mark.parametrize("workers", [0, 2])
def test_failing_pytest_reports_identity_before_summary(tmp_path: Path, workers: int) -> None:
    # A real child pytest, with and without xdist: no Guard fixture or command
    # runs, and the original assertion failure must retain pytest's exit code.
    test = tmp_path / "test_synthetic_native_gate.py"
    test.write_text(
        "import pytest\n"
        "@pytest.mark.parametrize('value', ['synthetic-private-parameter'])\n"
        "def test_failure(value):\n"
        "    assert False, 'synthetic-private-traceback'\n"
        "def test_success():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    config = tmp_path / "pytest.ini"
    config.write_text("[pytest]\n", encoding="utf-8")
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "PYTEST_ADDOPTS": "",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
    }
    env.pop("PYTEST_PLUGINS", None)
    args = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "--tb=no",
        "--noconftest",
        "-c",
        str(config),
        "--rootdir",
        str(tmp_path),
        "-p",
        "tests.native_gate_failure_reporter",
    ]
    if workers:
        args.extend(["-p", "xdist.plugin", "-n", str(workers), "--dist", "load", "--max-worker-restart", "0"])
    completed = subprocess.run(
        [*args, str(test)], cwd=ROOT, env=env, capture_output=True, text=True, check=False, timeout=60
    )
    assert completed.returncode == pytest.ExitCode.TESTS_FAILED, completed.stdout + completed.stderr
    expected = hashlib.sha256(b"test_synthetic_native_gate.py::test_failure[synthetic-private-parameter]").hexdigest()
    marker = f"native-gate-failure sha256={expected} phase=call"
    assert completed.stdout.count("native-gate-failure") == 1, completed.stdout
    assert marker in completed.stdout
    assert completed.stdout.index(marker) < completed.stdout.rindex("1 failed")
    assert "1 passed" in completed.stdout
