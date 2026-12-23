"""The installed authoring timeout carries only bounded progress and safe stack frames."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from scripts.ci import verify_extension_builder_install as install


@pytest.mark.parametrize("as_bytes", (False, True))
def test_timeout_progress_sanitizes_watchdog_frames_and_cli_data(as_bytes):
    stderr = "\n".join(
        (
            "discovery probe: reviewed-generate start",
            "Thread 0x00000000 (most recent call first):",
            r'  File "C:\private\account\native_resident_client.py", line 215 in close_native_resident_clients',
            '  File "/private/account/native_source_compiler.py", line 322 in _run_bounded',
            '  File "/private/account/secret-token.py", line 1 in dump_secret',
            "secret receipt from stderr",
            "discovery probe: reviewed-cleanup start",
        )
    )
    result = install._timeout_progress(stderr.encode() if as_bytes else stderr)
    assert result.splitlines() == [
        "discovery probe: reviewed-generate start",
        "discovery probe: reviewed-cleanup start",
        "discovery stack: native_resident_client.py:215 close_native_resident_clients",
        "discovery stack: native_source_compiler.py:322 _run_bounded",
    ]
    assert "private" not in result and "secret" not in result


def test_timeout_does_not_accept_late_authoring(monkeypatch, tmp_path):
    def timed_out(*args, **kwargs):
        assert kwargs["timeout"] == 300
        raise subprocess.TimeoutExpired(
            "private invocation",
            300,
            stderr=b"discovery probe: reviewed-cleanup start\nprivate output",
        )

    monkeypatch.setattr(install.subprocess, "run", timed_out)
    with pytest.raises(RuntimeError, match="exceeded 300 seconds") as failure:
        install._run(["test"], tmp_path, {}, timeout=300)
    assert "reviewed-cleanup start" in str(failure.value)
    assert "private" not in str(failure.value)


def test_timeout_diagnostics_are_bounded():
    stderr = "\n".join(
        ["discovery probe: reviewed-cleanup start"] * 40
        + ['  File "/private/native_resident_stream.py", line 1 in close'] * 100
    )
    assert len(install._timeout_progress(stderr).splitlines()) == 60


def test_real_watchdog_timeout_reports_the_blocked_frame(tmp_path):
    code = (
        "import faulthandler,sys,time;"
        "print('discovery probe: reviewed-generate start',file=sys.stderr,flush=True);"
        "print('private payload',file=sys.stderr,flush=True);"
        "faulthandler.dump_traceback_later(0.05);time.sleep(30)"
    )
    with pytest.raises(RuntimeError, match="exceeded 2 seconds") as failure:
        install._run([sys.executable, "-I", "-c", code], tmp_path, os.environ.copy(), timeout=2)
    message = str(failure.value)
    assert "reviewed-generate start" in message
    assert "discovery stack: <string>:" in message
    assert "private payload" not in message


def test_completed_discovery_failure_reports_only_safe_diagnostics(tmp_path):
    code = (
        "import faulthandler,sys;"
        "print('discovery probe: reviewed-generate start',file=sys.stderr,flush=True);"
        "print('private stdout',flush=True);"
        "print('private stderr',file=sys.stderr,flush=True);"
        "faulthandler.dump_traceback(file=sys.stderr,all_threads=True);"
        "raise AssertionError('private assertion')"
    )
    command = [
        sys.executable,
        "-I",
        "-c",
        f"exec(compile({code!r}, '/private/account/native_source_compiler.py', 'exec'))",
    ]
    with pytest.raises(RuntimeError, match="exited 1, expected 0") as failure:
        install._run(command, tmp_path, os.environ.copy(), discovery_probe=True)
    message = str(failure.value)
    assert "reviewed-generate start" in message
    assert "discovery stack: native_source_compiler.py:" in message
    assert "private" not in message


def test_reviewed_failure_reason_survives_the_probe_filter():
    reason = (
        "discovery probe: reviewed-failure exit=1 projections=0 cli_code=native_source "
        "resident_code=other_or_missing stderr_present=True"
    )
    stderr = "\n".join(
        (
            "discovery probe: reviewed-generate start",
            reason,
            "private stdout",
            '  File "/private/account/secret-token.py", line 1 in dump_secret',
        )
    )
    assert install._timeout_progress(stderr).splitlines() == [
        "discovery probe: reviewed-generate start",
        reason,
    ]


def test_reviewed_failure_reason_refuses_unlisted_fields():
    stderr = (
        "discovery probe: reviewed-failure exit=1 projections=0 cli_code=native_source "
        "resident_code=other_or_missing stderr_present=True token=private"
    )
    assert install._timeout_progress(stderr) == ""


def test_completed_discovery_failure_keeps_the_reviewed_reason(tmp_path):
    code = (
        "import sys;"
        "print('discovery probe: reviewed-generate start',file=sys.stderr,flush=True);"
        "print('discovery probe: reviewed-failure exit=1 projections=0 cli_code=native_source "
        "resident_code=other_or_missing stderr_present=True',file=sys.stderr,flush=True);"
        "print('private stdout',flush=True);"
        "raise SystemExit(1)"
    )
    with pytest.raises(RuntimeError, match="exited 1, expected 0") as failure:
        install._run([sys.executable, "-I", "-c", code], tmp_path, os.environ.copy(), discovery_probe=True)
    message = str(failure.value)
    assert "reviewed-failure exit=1 projections=0 cli_code=native_source" in message
    assert "private" not in message


def test_non_discovery_failure_preserves_existing_diagnostics(tmp_path):
    code = "import sys; print('fixture error',file=sys.stderr); sys.exit(1)"
    with pytest.raises(RuntimeError, match="fixture error"):
        install._run([sys.executable, "-I", "-c", code], tmp_path, os.environ.copy())
