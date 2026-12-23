"""Standard-stream containment for the restricted pytest backend."""

import io
import json
import os
import signal
import subprocess
import sys
import time

import pytest

from codex_plugin_scanner.guard.runtime import restricted_pytest_sandbox
from codex_plugin_scanner.guard.runtime.restricted_pytest_sandbox import _run_backend_process


@pytest.mark.usefixtures("native_hook_force")
def test_restricted_process_has_noninteractive_sanitized_standard_streams(
    capsys: pytest.CaptureFixture[str],
) -> None:
    return_code = _run_backend_process(
        [
            sys.executable,
            "-c",
            "import sys; print('stdin=' + repr(sys.stdin.read())); print('\\x1b[31mresult')",
        ],
        env=os.environ,
        timeout_seconds=5,
    )

    captured = capsys.readouterr()
    assert return_code == 0
    assert captured.out == "stdin=''\n\ufffd[31mresult\n"
    assert captured.err == ""


@pytest.mark.usefixtures("native_hook_force")
def test_private_capability_stdout_is_bounded_and_not_replayed(capsys):
    output = bytearray()
    code = _run_backend_process(
        [sys.executable, "-c", "import sys; print('capability-result'); print('diagnostic', file=sys.stderr)"],
        env=os.environ,
        timeout_seconds=5,
        stdout_capture=output,
    )
    assert code == 0 and output == b"capability-result\n"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "diagnostic" in captured.err


def _emit(text: str, code: int) -> list[str]:
    return [sys.executable, "-c", f"import sys; print({text!r}, file=sys.stderr); sys.exit({code})"]


@pytest.mark.usefixtures("native_hook_force")
def test_a_failed_run_that_reports_a_denied_write_gets_the_sandbox_note(capsys):
    code = _run_backend_process(
        _emit("Error: EPERM: operation not permitted, mkdir '/work/reports'", 1),
        env=os.environ,
        timeout_seconds=5,
        write_denial_note="Only $TMPDIR is writable.",
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.err.endswith("mkdir '/work/reports'\n\n[HOL Guard] Only $TMPDIR is writable.\n")
    assert "HOL Guard" not in captured.out


@pytest.mark.usefixtures("native_hook_force")
def test_a_merged_run_puts_the_note_after_its_merged_output(capsys):
    code = _run_backend_process(
        _emit("OSError: [Errno 30] Read-only file system: 'cache'", 2),
        env=os.environ,
        timeout_seconds=5,
        merge_stderr=True,
        write_denial_note="Only $TMPDIR is writable.",
    )
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out.endswith("'cache'\n\n[HOL Guard] Only $TMPDIR is writable.\n")
    assert captured.err == ""


@pytest.mark.parametrize(
    ("text", "exit_code", "note"),
    [
        ("EPERM: operation not permitted", 0, "note"),
        ("AssertionError: expected 2, got 3", 1, "note"),
        ("EPERM: operation not permitted", 1, None),
    ],
    ids=["passing-run", "unrelated-failure", "no-note-for-this-sandbox"],
)
@pytest.mark.usefixtures("native_hook_force")
def test_the_note_appears_only_for_a_failed_run_that_reports_a_denial(capsys, text, exit_code, note):
    code = _run_backend_process(_emit(text, exit_code), env=os.environ, timeout_seconds=5, write_denial_note=note)
    captured = capsys.readouterr()
    assert code == exit_code
    assert "HOL Guard" not in captured.err + captured.out


@pytest.mark.usefixtures("native_hook_force")
def test_replay_keeps_crlf_line_ends_and_fits_a_code_page_pipe(monkeypatch) -> None:
    destination = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
    raw = b"calc ok\r\nbar\rbaz \xe2\x9c\x93\n"
    with monkeypatch.context() as patch:
        patch.setattr(restricted_pytest_sandbox.sys, "stdout", destination)
        code = _run_backend_process(
            [sys.executable, "-c", f"import sys; sys.stdout.buffer.write({raw!r})"],
            env=os.environ,
            timeout_seconds=5,
        )
    assert code == 0
    destination.flush()
    destination.buffer.seek(0)
    assert destination.buffer.read() == b"calc ok\nbar?baz ?\n"


def test_write_sandbox_text_only_fits_the_destination_code_page() -> None:
    destination = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
    restricted_pytest_sandbox._write_sandbox_text("calc ok\r\nbar\rbaz \u2713\n\x1b", destination)
    destination.flush()
    destination.buffer.seek(0)
    assert destination.buffer.read() == b"calc ok\r\nbar\rbaz ?\n\x1b"


@pytest.mark.usefixtures("native_hook_force")
def test_a_note_chosen_from_the_output_names_the_cause(capsys):
    from codex_plugin_scanner.guard.runtime.contained_denial_note import denial_note

    connect_note = denial_note([b"Error: connect EPERM 203.0.113.7:443"])
    assert connect_note is not None

    code = _run_backend_process(
        _emit("Error: connect EPERM 203.0.113.7:443", 1),
        env=os.environ,
        timeout_seconds=5,
        write_denial_note=denial_note,
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.err.endswith(f"203.0.113.7:443\n\n[HOL Guard] {connect_note}\n")


@pytest.mark.usefixtures("native_hook_force")
def test_backend_launch_error_is_not_a_command_exit(tmp_path):
    with pytest.raises(restricted_pytest_sandbox.RestrictedPytestError) as raised:
        _run_backend_process(
            [str(tmp_path / "absent-program")],
            env=os.environ,
            cwd=tmp_path,
            timeout_seconds=5,
        )
    assert raised.value.reason_code == "pytest_restricted_sandbox_unavailable"
    assert raised.value.exit_code == 126
    assert str(raised.value).startswith("Native restricted execution could not complete: ")
    assert _run_backend_process(
        [sys.executable, "-c", "raise SystemExit(126)"],
        env=os.environ,
        cwd=tmp_path,
        timeout_seconds=5,
    ) == 126


@pytest.mark.skipif(os.name != "nt", reason="uses a Windows unsigned process status")
@pytest.mark.usefixtures("native_hook_force")
def test_windows_high_bit_exit_code_is_preserved(capsys):
    code = _run_backend_process(
        [sys.executable, "-c", "import ctypes; ctypes.windll.kernel32.ExitProcess(0xC0000005)"],
        env=os.environ,
        timeout_seconds=5,
    )
    assert code == 0xC0000005
    assert capsys.readouterr() == ("", "")


@pytest.mark.usefixtures("native_hook_force")
def test_private_raw_capture_is_limited_to_one_mib_without_text_replay(capsys):
    limit = 1024 * 1024
    output = bytearray()
    code = _run_backend_process(
        [
            sys.executable,
            "-c",
            "import sys; "
            f"sys.stdout.buffer.write(b'\\x00\\r\\x1b\\xff' * ({limit} // 4 + 1024)); "
            "print('diagnostic', file=sys.stderr)",
        ],
        env=os.environ,
        timeout_seconds=5,
        stdout_capture=output,
    )
    captured = capsys.readouterr()
    assert code == 0
    assert len(output) == limit
    assert output == b"\x00\r\x1b\xff" * (limit // 4)
    assert captured.out == ""
    assert captured.err == "diagnostic\n"


@pytest.mark.parametrize("merge_stderr", [False, True], ids=["separate", "merged"])
@pytest.mark.usefixtures("native_hook_force")
def test_timeout_replays_output_and_returns_124(capsys, merge_stderr):
    with pytest.raises(restricted_pytest_sandbox.RestrictedPytestError) as raised:
        _run_backend_process(
            [
                sys.executable,
                "-c",
                "import sys, time; print('stdout before timeout', flush=True); "
                "print('stderr before timeout', file=sys.stderr, flush=True); time.sleep(30)",
            ],
            env=os.environ,
            timeout_seconds=2,
            merge_stderr=merge_stderr,
        )
    captured = capsys.readouterr()
    assert raised.value.reason_code == "pytest_restricted_timeout"
    assert raised.value.exit_code == 124
    assert "stdout before timeout\n" in captured.out
    if merge_stderr:
        assert "stderr before timeout\n" in captured.out
        assert "stderr before timeout" not in captured.err
    else:
        assert "stderr before timeout\n" in captured.err
        assert "stderr before timeout" not in captured.out


@pytest.mark.skipif(os.name != "posix", reason="uses POSIX file locks to observe descendant lifetime")
@pytest.mark.parametrize("outcome", ["success", "timeout", "signal", "supervisor-killed"])
def test_parent_exit_cleans_up_descendants(native_hook_force, tmp_path, capsys, outcome):
    import fcntl

    lock_path = tmp_path / "descendant.lock"
    ready_path = tmp_path / "descendant.ready"
    stop_path = tmp_path / "descendant.stop"
    natural_exit_path = tmp_path / "descendant.natural-exit"
    child = (
        "import fcntl, pathlib, sys, time\n"
        "lock = open(sys.argv[1], 'a')\n"
        "fcntl.flock(lock, fcntl.LOCK_EX)\n"
        "pathlib.Path(sys.argv[2]).touch()\n"
        "stop = pathlib.Path(sys.argv[3])\n"
        "deadline = time.monotonic() + 15\n"
        "while not stop.exists() and time.monotonic() < deadline:\n"
        "    time.sleep(0.01)\n"
        "if not stop.exists():\n"
        "    pathlib.Path(sys.argv[4]).touch()\n"
    )
    parent = (
        "import pathlib, subprocess, sys, time\n"
        f"child = subprocess.Popen([sys.executable, '-c', {child!r}, *sys.argv[1:]])\n"
        "ready = pathlib.Path(sys.argv[2])\n"
        "deadline = time.monotonic() + 5\n"
        "while not ready.exists():\n"
        "    if child.poll() is not None or time.monotonic() >= deadline:\n"
        "        child.kill()\n"
        "        child.wait()\n"
        "        raise SystemExit(1)\n"
        "    time.sleep(0.01)\n"
        "print('parent ready', flush=True)\n"
    )
    if outcome == "supervisor-killed":
        parent += (
            "stop = pathlib.Path(sys.argv[3])\n"
            "deadline = time.monotonic() + 15\n"
            "while not stop.exists() and time.monotonic() < deadline:\n"
            "    time.sleep(0.01)\n"
        )
    elif outcome == "timeout":
        parent += "time.sleep(15)\n"
    elif outcome == "signal":
        parent += "import os, signal; os.kill(os.getpid(), signal.SIGTERM)\n"
    try:
        arguments = [
            sys.executable,
            "-c",
            parent,
            str(lock_path),
            str(ready_path),
            str(stop_path),
            str(natural_exit_path),
        ]
        if outcome == "supervisor-killed":
            from codex_plugin_scanner.guard.codex_hook_launch_runtime import launcher_popen_options
            from codex_plugin_scanner.guard.native_runtime import _isolated_environment

            request = {
                "command": arguments,
                "environment": dict(os.environ),
                "cwd": str(tmp_path.resolve()),
                "timeout_seconds": 20,
                "node_virtual_address_space": False,
                "merge_stderr": False,
            }
            with subprocess.Popen(
                [str(native_hook_force), "restricted-backend", "--stdin"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=_isolated_environment(),
                **launcher_popen_options(),
            ) as supervisor:
                try:
                    supervisor.stdin.write(json.dumps(request).encode() + b"\n")
                    supervisor.stdin.flush()
                    deadline = time.monotonic() + 5
                    while not ready_path.exists():
                        assert supervisor.poll() is None, "supervisor exited before descendant readiness"
                        assert time.monotonic() < deadline, "descendant did not become ready"
                        time.sleep(0.01)
                    supervisor.kill()
                    assert supervisor.wait(timeout=5) == -signal.SIGKILL
                finally:
                    supervisor.stdin.close()
                    if supervisor.poll() is None:
                        supervisor.kill()
                        supervisor.wait(timeout=5)
        elif outcome == "timeout":
            with pytest.raises(restricted_pytest_sandbox.RestrictedPytestError) as raised:
                _run_backend_process(arguments, env=os.environ, cwd=tmp_path, timeout_seconds=8)
            assert raised.value.reason_code == "pytest_restricted_timeout"
            assert raised.value.exit_code == 124
        else:
            code = _run_backend_process(arguments, env=os.environ, cwd=tmp_path, timeout_seconds=8)
            assert code == (128 + signal.SIGTERM if outcome == "signal" else 0)
        captured = capsys.readouterr()
        assert ready_path.exists(), "descendant must acquire the lock before its parent exits"
        assert captured.out == ("" if outcome == "supervisor-killed" else "parent ready\n")
        assert captured.err == ""
        with lock_path.open("a") as lock:
            deadline = time.monotonic() + 2
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    assert not natural_exit_path.exists(), "descendant exited naturally before cleanup probe"
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        pytest.fail(f"descendant still holds its lock after {outcome} parent exit")
                    time.sleep(0.01)
    finally:
        # Release only this disposable child if a regression leaves it alive.
        stop_path.touch()


@pytest.mark.skipif(os.name != "posix", reason="uses POSIX signal exit status")
@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM], ids=["sigint", "sigterm"])
@pytest.mark.usefixtures("native_hook_force")
def test_signal_exit_replays_output_and_returns_shell_status(capsys, signum):
    code = _run_backend_process(
        [
            sys.executable,
            "-c",
            f"import os, signal; signal.signal({int(signum)}, signal.SIG_DFL); "
            f"print('before signal', flush=True); os.kill(os.getpid(), {int(signum)})",
        ],
        env=os.environ,
        timeout_seconds=5,
    )
    captured = capsys.readouterr()
    assert code == 128 + signum
    assert captured.out == "before signal\n"
    assert captured.err == ""


@pytest.mark.parametrize(
    ("channel", "cancel"),
    [
        pytest.param("pipe", None, id="stdin-eof"),
        pytest.param("pipe", signal.SIGINT, id="pipe-sigint"),
        pytest.param("pipe", signal.SIGTERM, id="pipe-sigterm"),
        pytest.param(
            "signal",
            signal.SIGINT,
            id="os-sigint",
            marks=pytest.mark.skipif(os.name != "posix", reason="requires POSIX signal forwarding"),
        ),
        pytest.param(
            "signal",
            signal.SIGTERM,
            id="os-sigterm",
            marks=pytest.mark.skipif(os.name != "posix", reason="requires POSIX signal forwarding"),
        ),
    ],
)
def test_native_supervisor_cancellation_reaps_its_child(native_hook_force, tmp_path, channel, cancel):
    from codex_plugin_scanner.guard.codex_hook_launch_runtime import launcher_popen_options
    from codex_plugin_scanner.guard.native_runtime import _isolated_environment

    ready = tmp_path / "child.ready"
    child = (
        "import pathlib, signal, sys, time; "
        "signal.signal(signal.SIGINT, signal.SIG_DFL); "
        "signal.signal(signal.SIGTERM, signal.SIG_DFL); "
        "pathlib.Path(sys.argv[1]).touch(); time.sleep(15)"
    )
    request = {
        "command": [sys.executable, "-c", child, str(ready)],
        "environment": dict(os.environ),
        "cwd": str(tmp_path.resolve()),
        "timeout_seconds": 20,
        "node_virtual_address_space": False,
        "merge_stderr": False,
    }
    with subprocess.Popen(
        [str(native_hook_force), "restricted-backend", "--stdin"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_isolated_environment(),
        **launcher_popen_options(),
    ) as supervisor:
        assert supervisor.stdin is not None and supervisor.stdout is not None
        try:
            supervisor.stdin.write(json.dumps(request).encode() + b"\n")
            supervisor.stdin.flush()
            deadline = time.monotonic() + 5
            while not ready.exists():
                assert supervisor.poll() is None, "supervisor exited before its child was ready"
                assert time.monotonic() < deadline, "child did not become ready"
                time.sleep(0.01)
            if cancel is None:
                supervisor.stdin.close()
            elif channel == "signal":
                supervisor.send_signal(cancel)
            else:
                supervisor.stdin.write(f"{int(cancel)}\n".encode())
                supervisor.stdin.flush()
            assert supervisor.wait(timeout=5) == 0
            result = json.loads(supervisor.stdout.read())
        finally:
            supervisor.stdin.close()
            if supervisor.poll() is None:
                try:
                    supervisor.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    supervisor.kill()
                    supervisor.wait()
    expected = 1 if os.name == "nt" else 128 + (signal.SIGKILL if cancel is None else cancel)
    assert result["exit_code"] == expected
    assert result["timed_out"] is False
    assert result["stdout"]["base64"] == result["stderr"]["base64"] == ""
