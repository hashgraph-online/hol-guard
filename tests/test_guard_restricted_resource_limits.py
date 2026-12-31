"""Restricted execution delegates containment to a fail-closed native transport."""

import base64
import io
import json
import signal
import subprocess
import sys
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call

import pytest

from codex_plugin_scanner.guard import codex_hook_launch_runtime, native_restricted_pytest, native_runtime
from codex_plugin_scanner.guard.runtime import restricted_pytest_sandbox as sandbox
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE


def _result(**changes):
    return {
        "schema": "guard-restricted-backend-result.v1",
        "exit_code": 0,
        "timed_out": False,
        "write_denied": False,
        "stdout": {"base64": "", "text": "", "truncated": False},
        "stderr": {"base64": "", "text": "", "truncated": False},
        **changes,
    }


def _fallback_command():
    return [
        sys.executable,
        "-c",
        "from pathlib import Path; Path('unexpected-python-fallback').touch()",
    ]


@pytest.fixture
def native_transport(monkeypatch):
    """Exercise the real wire transport without launching any executable."""
    process = MagicMock()
    process.__enter__.return_value = process
    process.returncode = 0
    process.wait.return_value = 0
    process.stdin.write.side_effect = len
    process.stdout = io.BytesIO(json.dumps(_result()).encode())
    popen = Mock(return_value=process)
    # Do not replace Popen globally: other native services share subprocess.
    monkeypatch.setattr(
        native_restricted_pytest,
        "subprocess",
        SimpleNamespace(
            Popen=popen,
            PIPE=subprocess.PIPE,
            DEVNULL=subprocess.DEVNULL,
            SubprocessError=subprocess.SubprocessError,
            TimeoutExpired=subprocess.TimeoutExpired,
        ),
    )
    monkeypatch.setattr(native_restricted_pytest, "_restricted_backend_path", lambda: "verified-test-runtime")
    monkeypatch.setattr(codex_hook_launch_runtime, "launcher_popen_options", lambda: {})
    monkeypatch.setattr(native_runtime, "_isolated_environment", lambda: {"NATIVE_TRANSPORT_TEST": "1"})
    return process, popen


def test_missing_native_runtime_fails_closed_without_python_execution(monkeypatch, native_transport, tmp_path):
    _, popen = native_transport
    monkeypatch.setattr(native_restricted_pytest, "_restricted_backend_path", lambda: None)
    with pytest.raises(sandbox.RestrictedPytestError, match="execution was not started"):
        sandbox._run_backend_process(_fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7)
    popen.assert_not_called()
    assert not (tmp_path / "unexpected-python-fallback").exists()


def test_worker_thread_is_rejected_before_launch(native_transport, tmp_path):
    process, popen = native_transport
    failures = []

    def run():
        try:
            sandbox._run_backend_process(_fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7)
        except Exception as error:
            failures.append(error)

    worker = threading.Thread(target=run)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert len(failures) == 1
    assert isinstance(failures[0], sandbox.RestrictedPytestError)
    assert failures[0].reason_code == PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE
    assert "execution was not started" in str(failures[0])
    popen.assert_not_called()
    process.stdin.write.assert_not_called()
    assert not (tmp_path / "unexpected-python-fallback").exists()


def test_native_launch_failure_does_not_retry_with_python(native_transport, tmp_path):
    _, popen = native_transport
    popen.side_effect = OSError("synthetic launch failure")
    with pytest.raises(sandbox.RestrictedPytestError, match="no Python fallback was run"):
        sandbox._run_backend_process(_fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7)
    assert popen.call_count == 1
    assert not (tmp_path / "unexpected-python-fallback").exists()


@pytest.mark.parametrize("supervisor_timeout", [False, True], ids=["eof-exit", "forced-reap"])
def test_reader_start_failure_reaps_supervisor_without_sending_request(
    monkeypatch, native_transport, tmp_path, supervisor_timeout
):
    process, popen = native_transport
    reader = Mock()
    reader.start.side_effect = RuntimeError("synthetic thread exhaustion")
    monkeypatch.setattr(
        native_restricted_pytest,
        "threading",
        SimpleNamespace(
            Thread=Mock(return_value=reader),
            current_thread=threading.current_thread,
            main_thread=threading.main_thread,
        ),
    )
    if supervisor_timeout:
        process.wait.side_effect = [subprocess.TimeoutExpired("verified-test-runtime", 5), 0]
    with pytest.raises(sandbox.RestrictedPytestError, match="no Python fallback was run"):
        sandbox._run_backend_process(_fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7)
    assert popen.call_count == 1
    process.stdin.write.assert_not_called()
    process.stdin.close.assert_called_once()
    reader.join.assert_not_called()
    if supervisor_timeout:
        process.kill.assert_called_once()
        assert process.wait.call_args_list == [call(timeout=5), call()]
    else:
        process.kill.assert_not_called()
        assert process.wait.call_args_list == [call(timeout=5)]
    assert not (tmp_path / "unexpected-python-fallback").exists()


@pytest.mark.parametrize("node_virtual_address_space", [False, True], ids=["ordinary", "node-headroom"])
@pytest.mark.parametrize("merge_stderr", [False, True], ids=["separate", "merged"])
def test_backend_forwards_containment_flags_environment_cwd_and_timeout(
    native_transport, tmp_path, capsys, node_virtual_address_space, merge_stderr
):
    process, popen = native_transport
    process.stdout = io.BytesIO(
        json.dumps(
            _result(
                exit_code=7,
                stdout={
                    "base64": base64.b64encode(b"\x1b[31mnative\r\n").decode("ascii"),
                    "text": "\ufffd[31mnative\n",
                    "truncated": False,
                },
            )
        ).encode()
    )
    command = _fallback_command()
    environment = {"SYNTHETIC_CHILD_SETTING": "one two"}
    code = sandbox._run_backend_process(
        command,
        env=environment,
        cwd=tmp_path,
        timeout_seconds=7,
        node_virtual_address_space=node_virtual_address_space,
        merge_stderr=merge_stderr,
    )
    assert code == 7
    captured = capsys.readouterr()
    assert captured.out == "\ufffd[31mnative\n"
    assert captured.err == ""
    popen.assert_called_once_with(
        ["verified-test-runtime", "restricted-backend", "--stdin"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
        env={"NATIVE_TRANSPORT_TEST": "1"},
    )
    process.stdin.write.assert_called_once()
    request = bytes(process.stdin.write.call_args.args[0])
    assert request.endswith(b"\n")
    assert json.loads(request) == {
        "command": command,
        "environment": environment,
        "cwd": str(tmp_path),
        "timeout_seconds": 7,
        "node_virtual_address_space": node_virtual_address_space,
        "merge_stderr": merge_stderr,
    }
    process.stdin.flush.assert_not_called()
    process.stdin.close.assert_called_once()
    assert not (tmp_path / "unexpected-python-fallback").exists()


def test_transport_handles_short_pipe_reads_and_writes(native_transport, tmp_path):
    process, _ = native_transport
    sent = bytearray()

    def write(part):
        sent.extend(part[:7])
        return min(len(part), 7)

    class ShortReads(io.BytesIO):
        def read(self, size=-1):
            return super().read(min(size, 7))

    process.stdin.write.side_effect = write
    process.stdout = ShortReads(json.dumps(_result()).encode())
    command = _fallback_command()
    assert sandbox._run_backend_process(command, env={}, cwd=tmp_path, timeout_seconds=7) == 0
    assert sent.endswith(b"\n")
    assert json.loads(sent)["command"] == command
    assert process.stdin.write.call_count > 1


@pytest.mark.parametrize("failure", ["stalled", "start", "closed", "error"])
def test_request_writer_failure_closes_transport_before_execution(
    monkeypatch, native_transport, tmp_path, failure
):
    process, _ = native_transport
    if failure in {"stalled", "start"}:
        reader, writer = Mock(), Mock()
        writer.is_alive.return_value = True
        if failure == "start":
            writer.start.side_effect = RuntimeError("synthetic thread exhaustion")
        monkeypatch.setattr(
            native_restricted_pytest,
            "threading",
            SimpleNamespace(
                Thread=Mock(side_effect=[reader, writer]),
                current_thread=threading.current_thread,
                main_thread=threading.main_thread,
            ),
        )
    elif failure == "closed":
        process.stdin.write.side_effect = lambda _: 0
    else:
        process.stdin.write.side_effect = OSError("synthetic write failure")
    with pytest.raises(sandbox.RestrictedPytestError, match="no Python fallback was run"):
        sandbox._run_backend_process(_fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7)
    process.stdin.close.assert_called_once()
    assert process.wait.call_args_list == [call(timeout=5)]
    if failure == "stalled":
        assert writer.join.call_args_list == [call(timeout=10), call(timeout=1)]
        process.stdin.write.assert_not_called()
    elif failure == "start":
        writer.join.assert_not_called()
        reader.join.assert_called_once_with(timeout=1)
        process.stdin.write.assert_not_called()
    assert not (tmp_path / "unexpected-python-fallback").exists()


def test_native_timeout_replays_diagnostics_and_preserves_private_bytes(native_transport, tmp_path, capsys):
    process, _ = native_transport
    raw = b"private\r\n\x00\xff"
    process.stdout = io.BytesIO(
        json.dumps(
            _result(
                exit_code=137,
                timed_out=True,
                stdout={"base64": base64.b64encode(raw).decode("ascii"), "text": "private\n??", "truncated": False},
                stderr={
                    "base64": base64.b64encode(b"diagnostic\n").decode("ascii"),
                    "text": "diagnostic\n",
                    "truncated": False,
                },
            )
        ).encode()
    )
    output = bytearray()
    with pytest.raises(sandbox.RestrictedPytestError) as raised:
        sandbox._run_backend_process(
            _fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7, stdout_capture=output
        )
    assert raised.value.reason_code == "pytest_restricted_timeout"
    assert raised.value.exit_code == 124
    assert output == raw
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "diagnostic\n" in captured.err
    assert not (tmp_path / "unexpected-python-fallback").exists()


@pytest.mark.parametrize(
    "failure",
    [
        "invalid-json",
        "wrong-schema",
        "boolean-exit-code",
        "negative-exit-code",
        "nonboolean-timeout",
        "nonboolean-denial",
        "invalid-base64",
        "missing-truncation",
        "oversized-stdout",
        "oversized-stderr",
        "oversized-text",
        "nonzero-supervisor-exit",
    ],
)
def test_invalid_native_results_fail_closed_without_replay_or_fallback(native_transport, tmp_path, capsys, failure):
    process, popen = native_transport
    result = _result()
    if failure == "wrong-schema":
        result["schema"] = "guard-restricted-backend-result.v0"
    elif failure == "boolean-exit-code":
        result["exit_code"] = True
    elif failure == "negative-exit-code":
        result["exit_code"] = -1
    elif failure == "nonboolean-timeout":
        result["timed_out"] = 1
    elif failure == "nonboolean-denial":
        result["write_denied"] = "false"
    elif failure == "invalid-base64":
        result["stdout"]["base64"] = "%%%"
    elif failure == "missing-truncation":
        del result["stderr"]["truncated"]
    elif failure in {"oversized-stdout", "oversized-stderr"}:
        result[failure.removeprefix("oversized-")]["base64"] = base64.b64encode(b"x" * (1024 * 1024 + 1)).decode()
    elif failure == "oversized-text":
        result["stdout"]["text"] = "x" * (1024 * 1024 + 129)
    elif failure == "nonzero-supervisor-exit":
        process.returncode = 1
    process.stdout = io.BytesIO(b"not-json" if failure == "invalid-json" else json.dumps(result).encode())
    output = bytearray()
    with pytest.raises(sandbox.RestrictedPytestError, match="no Python fallback was run"):
        sandbox._run_backend_process(
            _fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7, stdout_capture=output
        )
    assert popen.call_count == 1
    assert output == b""
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    assert not (tmp_path / "unexpected-python-fallback").exists()


def test_transport_accepts_maximum_raw_and_sanitized_streams(native_transport, tmp_path, capsys):
    process, _ = native_transport
    raw = b"\xff" * (1024 * 1024)
    notice = "\n[HOL Guard truncated restricted pytest output]\n"
    text = "\ufffd" * len(raw) + notice
    stream = {"base64": base64.b64encode(raw).decode("ascii"), "text": text, "truncated": True}
    response = json.dumps(_result(stdout=stream, stderr=stream), ensure_ascii=False).encode()
    assert len(response) < 12 * 1024 * 1024
    process.stdout = io.BytesIO(response)
    output = bytearray()
    assert (
        sandbox._run_backend_process(
            _fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7, stdout_capture=output
        )
        == 0
    )
    assert output == raw
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == text
    assert not (tmp_path / "unexpected-python-fallback").exists()


def test_native_resource_limit_refusal_is_propagated_without_execution(native_transport, tmp_path):
    process, popen = native_transport
    process.stdout = io.BytesIO(
        json.dumps(
            {
                "reason_code": PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
                "message": "Native sandbox resource limits are unavailable; execution was not started.",
            }
        ).encode()
    )
    with pytest.raises(sandbox.RestrictedPytestError, match=r"resource limits.*execution was not started"):
        sandbox._run_backend_process(
            _fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7, node_virtual_address_space=True
        )
    assert popen.call_count == 1
    assert not (tmp_path / "unexpected-python-fallback").exists()


@pytest.mark.parametrize("supervisor_timeout", [False, True], ids=["success", "supervisor-timeout"])
def test_transport_relays_signal_lines_closes_stdin_and_restores_handlers(
    monkeypatch, native_transport, tmp_path, supervisor_timeout
):
    process, _ = native_transport
    previous = {signal.SIGINT: object(), signal.SIGTERM: object()}
    handlers = dict(previous)

    def install_handler(signum, handler):
        old = handlers[signum]
        handlers[signum] = handler
        return old

    monkeypatch.setattr(
        native_restricted_pytest,
        "signal",
        SimpleNamespace(SIGINT=signal.SIGINT, SIGTERM=signal.SIGTERM, signal=install_handler),
    )
    write = Mock()
    monkeypatch.setattr(native_restricted_pytest, "os", SimpleNamespace(write=write))
    process.stdin.fileno.return_value = 42

    def wait(*, timeout=None):
        if timeout == 17:
            handlers[signal.SIGINT](signal.SIGINT, None)
            handlers[signal.SIGTERM](signal.SIGTERM, None)
        if supervisor_timeout and timeout is not None:
            raise subprocess.TimeoutExpired("verified-test-runtime", timeout)
        return 0

    process.wait.side_effect = wait
    if supervisor_timeout:
        with pytest.raises(sandbox.RestrictedPytestError, match="no Python fallback was run"):
            sandbox._run_backend_process(_fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7)
        process.kill.assert_called_once()
        assert process.wait.call_args_list == [call(timeout=17), call(timeout=5), call()]
    else:
        assert sandbox._run_backend_process(_fallback_command(), env={}, cwd=tmp_path, timeout_seconds=7) == 0
        process.kill.assert_not_called()
        assert process.wait.call_args_list == [call(timeout=17), call(timeout=5)]
    assert write.call_args_list == [call(42, b"2\n"), call(42, b"15\n")]
    assert handlers == previous
    process.stdin.close.assert_called_once()
    assert not (tmp_path / "unexpected-python-fallback").exists()
