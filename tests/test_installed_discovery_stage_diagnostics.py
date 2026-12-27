"""Check tracing inside the installed discovery probe without a wheel build."""

from __future__ import annotations

import ast
import io
import runpy
import subprocess
import sys
from contextlib import contextmanager, redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts" / "ci"
PROBE = SCRIPTS / "extension_discovery_install_probe.py.txt"
HELPERS = {"milestone", "tracked_call", "tracked_copy", "trace_native"}


def _helpers(**target):
    parsed = ast.parse(PROBE.read_text(encoding="utf-8"))
    selected = [node for node in parsed.body if isinstance(node, ast.FunctionDef) and node.name in HELPERS]
    namespace = {"contextmanager": contextmanager, "patch": patch, **target}
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(PROBE), "exec"),
        namespace,
    )
    return namespace


def test_stage_trace_does_not_change_results_or_captured_cli_output():
    @contextmanager
    def copy():
        yield ("manifest", "verified binary")

    def process(path, args, **kwargs):
        return path, args, kwargs

    def source(*args):
        return args

    lifecycle = SimpleNamespace(verified_packaged_runtime=copy)
    offline = SimpleNamespace(_run_native_process=process)
    compiler = SimpleNamespace(_run_bounded=source)
    kit = SimpleNamespace(run_source_compiler=source)
    progress, cli = io.StringIO(), io.StringIO()
    namespace = _helpers(
        _PROBE_PROGRESS=progress,
        lifecycle=lifecycle,
        offline_authoring_native=offline,
        source_compiler_module=compiler,
        kit_module=kit,
    )
    with redirect_stderr(cli), namespace["trace_native"]():
        with lifecycle.verified_packaged_runtime() as state:
            assert state == ("manifest", "verified binary")
            assert offline._run_native_process("private", ("extension-discovery",), text="hidden") == (
                "private",
                ("extension-discovery",),
                {"text": "hidden"},
            )
            assert kit.run_source_compiler("private") == ("private",)
            assert compiler._run_bounded("private") == ("private",)
        print("CLI diagnostic", file=sys.stderr)
    assert offline._run_native_process is process and kit.run_source_compiler is source
    assert lifecycle.verified_packaged_runtime is copy and compiler._run_bounded is source
    assert cli.getvalue() == "CLI diagnostic\n"
    assert progress.getvalue().splitlines() == [
        f"discovery probe: {phase} {state}"
        for phase, state in (
            ("verified-copy", "start"),
            ("verified-copy", "done"),
            ("offline-discovery", "start"),
            ("offline-discovery", "done"),
            ("kit-compiler", "start"),
            ("kit-compiler", "done"),
            ("compiler-process", "start"),
            ("compiler-process", "done"),
            ("copy-release", "start"),
            ("copy-release", "done"),
        )
    ]


@pytest.mark.parametrize("as_bytes", [False, True])
def test_outer_timeout_keeps_last_stage_but_not_cli_data(monkeypatch, tmp_path, as_bytes):
    verifier = runpy.run_path(str(SCRIPTS / "verify_extension_builder_install.py"))
    stderr = "discovery probe: help-replay-native start\nprivate fixture\ndiscovery probe: offline-discovery start\n"

    def timeout(*args, **kwargs):
        assert kwargs["timeout"] == 300
        raise subprocess.TimeoutExpired("private command", 300, stderr=stderr.encode() if as_bytes else stderr)

    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(RuntimeError, match="exceeded 300 seconds") as failure:
        verifier["_run"](["private command"], tmp_path, {}, timeout=300)
    assert "help-replay-native start" in str(failure.value)
    assert "offline-discovery start" in str(failure.value)
    assert "private" not in str(failure.value)


def test_real_timeout_reports_the_stalled_phase(tmp_path):
    verifier = runpy.run_path(str(SCRIPTS / "verify_extension_builder_install.py"))
    code = (
        "import sys,time;"
        "print('discovery probe: help-replay-native start',file=sys.stderr,flush=True);"
        "print('private output',file=sys.stderr,flush=True);"
        "print('discovery probe: offline-discovery start',file=sys.stderr,flush=True);"
        "time.sleep(30)"
    )
    with pytest.raises(RuntimeError, match="exceeded 2 seconds") as failure:
        verifier["_run"]([sys.executable, "-I", "-c", code], tmp_path, {}, timeout=2)
    assert "help-replay-native start" in str(failure.value)
    assert "offline-discovery start" in str(failure.value)
    assert "private" not in str(failure.value)
