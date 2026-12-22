"""Containment contracts for optional third-party scanner processes."""

import errno
import json
import os
import subprocess
import sys
import time

import pytest

from codex_plugin_scanner.integrations import scanner_subprocess as scanner_subprocess_module
from codex_plugin_scanner.integrations.scanner_subprocess import (
    MAX_SCANNER_OUTPUT_BYTES,
    run_bounded_scanner_process,
    scrubbed_scanner_env,
)


def test_scanner_environment_keeps_runtime_context_but_drops_ambient_secrets(monkeypatch) -> None:
    monkeypatch.setenv("PATH", "/trusted/bin")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")

    env = scrubbed_scanner_env()

    assert env["PATH"] == "/trusted/bin"
    assert "AWS_SECRET_ACCESS_KEY" not in env


def test_scanner_process_rejects_relative_executable_before_spawn(monkeypatch) -> None:
    def fail_spawn(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("an untrusted executable must not reach process creation")

    monkeypatch.setattr(scanner_subprocess_module, "_spawn_scanner_process", fail_spawn)

    with pytest.raises(ValueError, match="absolute path"):
        run_bounded_scanner_process(
            ["python", "-c", "print('unsafe path lookup')"],
            env={"PATH": "/attacker-controlled"},
            timeout_seconds=1,
        )


def test_scanner_process_rejects_nul_in_data_argument() -> None:
    with pytest.raises(ValueError, match="NUL"):
        run_bounded_scanner_process(
            [sys.executable, "safe\x00unsafe"],
            env=scrubbed_scanner_env(),
            timeout_seconds=1,
        )


@pytest.mark.skipif(os.name == "nt", reason="symlink launchers are a POSIX virtualenv contract")
def test_scanner_validation_preserves_absolute_virtualenv_style_launcher(tmp_path) -> None:
    launcher = tmp_path / "venv with spaces" / "python"
    launcher.parent.mkdir()
    launcher.symlink_to(sys.executable)

    command = scanner_subprocess_module._validated_scanner_argv([str(launcher), "data"])

    assert command == [str(launcher), "data"]


def test_scanner_process_preserves_shell_metacharacters_as_one_data_argument() -> None:
    data = "$(not-a-command); 'quoted value' && still-data"
    result = run_bounded_scanner_process(
        [sys.executable, "-c", "import sys; print(sys.argv[1])", data],
        env=scrubbed_scanner_env(),
        timeout_seconds=5,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == data


def test_scanner_process_preserves_invalid_output_bytes_without_replacement_glyphs() -> None:
    result = run_bounded_scanner_process(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'prefix\\xffsuffix')"],
        env=scrubbed_scanner_env(),
        timeout_seconds=5,
    )

    assert result.stdout_bytes == b"prefix\xffsuffix"
    assert "�" not in result.stdout
    assert "\\xff" in result.stdout


def test_posix_lockdown_executes_only_the_validated_absolute_executable(monkeypatch) -> None:
    executable = sys.executable
    data = "; still one argument"
    monkeypatch.setattr(scanner_subprocess_module.sys, "argv", ["bootstrap", json.dumps([executable, data])])
    monkeypatch.setattr(scanner_subprocess_module.sys, "platform", "linux")
    monkeypatch.setattr(scanner_subprocess_module, "_install_linux_process_group_lockdown", lambda **kw: None)
    observed: dict[str, object] = {}

    class ExecveCalledError(Exception):
        pass

    def fake_execve(path: str, argv: list[str], env: object) -> None:
        observed.update(path=path, argv=argv, env=env)
        raise ExecveCalledError

    monkeypatch.setattr(scanner_subprocess_module.os, "execve", fake_execve)

    with pytest.raises(ExecveCalledError):
        scanner_subprocess_module._exec_posix_scanner_with_lockdown()

    assert observed["path"] == executable
    assert observed["argv"] == [executable, data]
    assert observed["env"] is os.environ


def test_scanner_process_timeout_terminates_and_bounds_output() -> None:
    result = run_bounded_scanner_process(
        [
            sys.executable,
            "-c",
            "import sys,time; sys.stdout.write('x' * 2048); sys.stdout.flush(); time.sleep(5)",
        ],
        env=scrubbed_scanner_env(),
        timeout_seconds=0.1,
    )

    assert result.timed_out is True
    assert len(result.stdout.encode()) <= MAX_SCANNER_OUTPUT_BYTES


@pytest.mark.skipif(os.name != "posix", reason="interactive scanner transport is POSIX-only")
def test_scanner_exchange_reaps_child_when_callback_raises(monkeypatch) -> None:
    spawn = scanner_subprocess_module._spawn_scanner_process
    children: list[subprocess.Popen[bytes]] = []

    def capture_child(*args, **kwargs) -> subprocess.Popen[bytes]:
        child = spawn(*args, **kwargs)
        children.append(child)
        return child

    def fail_exchange(captured: bytes) -> tuple[bytes, bool]:
        assert captured == b"ready\n"
        raise RuntimeError("exchange callback failed")

    monkeypatch.setattr(scanner_subprocess_module, "_spawn_scanner_process", capture_child)

    with pytest.raises(RuntimeError, match="exchange callback failed"):
        run_bounded_scanner_process(
            [sys.executable, "-c", "import sys,time; sys.stdin.readline(); print('ready', flush=True); time.sleep(10)"],
            env=scrubbed_scanner_env(),
            timeout_seconds=5,
            input_text="start\n",
            stdin_exchange=fail_exchange,
        )

    assert children[0].returncode is not None


@pytest.mark.skipif(os.name != "posix", reason="interactive scanner transport is POSIX-only")
def test_scanner_exchange_times_out_waiting_for_reply() -> None:
    result = run_bounded_scanner_process(
        [sys.executable, "-c", "import sys; sys.stdin.read()"],
        env=scrubbed_scanner_env(),
        timeout_seconds=0.5,
        input_text="start\n",
        stdin_exchange=lambda _captured: (b"", False),
    )

    assert result.timed_out
    assert result.stdout == ""


def test_scanner_process_discards_output_beyond_the_capture_budget() -> None:
    result = run_bounded_scanner_process(
        [sys.executable, "-c", f"import sys; sys.stdout.write('x' * {MAX_SCANNER_OUTPUT_BYTES + 1024})"],
        env=scrubbed_scanner_env(),
        timeout_seconds=5,
    )

    assert result.returncode == 0
    assert len(result.stdout.encode()) == MAX_SCANNER_OUTPUT_BYTES


def test_scanner_process_terminates_descendant_holding_captured_pipes() -> None:
    started = time.monotonic()
    result = run_bounded_scanner_process(
        [
            sys.executable,
            "-c",
            (
                "import subprocess,sys; "
                "\ntry:\n"
                " child=subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'], "
                "start_new_session=True)\n"
                " print(f'child pid={child.pid}')\n"
                "except OSError:\n"
                " print('child spawn blocked')\n"
                "print('leader done')"
            ),
        ],
        env=scrubbed_scanner_env(),
        timeout_seconds=1,
    )

    assert result.returncode == 0
    assert result.timed_out is False
    assert "leader done" in result.stdout
    assert time.monotonic() - started < 2
    if os.name == "posix" and "child pid=" in result.stdout:
        child_pid = int(
            next(line for line in result.stdout.splitlines() if line.startswith("child pid=")).split("=", 1)[1]
        )
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        else:
            pytest.fail("scanner descendant survived process-group cleanup")


def test_linux_scanner_lockdown_rejects_compat_architectures_and_x32() -> None:
    instructions = scanner_subprocess_module._linux_process_group_lockdown_instructions("x86_64")
    encoded = [(item.code, item.jt, item.jf, item.k) for item in instructions]

    assert encoded[:6] == [
        (0x20, 0, 0, 4),
        (0x15, 1, 0, 0xC000003E),
        (0x06, 0, 0, 0x80000000),
        (0x20, 0, 0, 0),
        (0x45, 0, 1, 0x40000000),
        (0x06, 0, 0, 0x80000000),
    ]
    assert encoded[6:] == [
        (0x15, 0, 1, 109),
        (0x06, 0, 0, 0x00050001),
        (0x15, 0, 1, 112),
        (0x06, 0, 0, 0x00050001),
        (0x06, 0, 0, 0x7FFF0000),
    ]


def test_linux_mcp_lockdown_denies_network_syscalls() -> None:
    instructions = scanner_subprocess_module._linux_process_group_lockdown_instructions("x86_64", deny_network=True)
    encoded = [(item.code, item.jt, item.jf, item.k) for item in instructions]

    checked_syscalls = {entry[3] for entry in encoded if entry[0] == 0x15}
    assert {41, 42, 44, 46, 49, 50, 288}.issubset(checked_syscalls)
    assert {76, 82, 83, 87, 101, 132, 133, 188, 197, 235, 310, 311, 425, 426, 427, 452, 463, 466}.issubset(
        checked_syscalls
    )
    assert {56, 57, 58, 435}.issubset(checked_syscalls)


def test_linux_arm_mcp_lockdown_denies_network_syscalls() -> None:
    instructions = scanner_subprocess_module._linux_process_group_lockdown_instructions("aarch64", deny_network=True)
    encoded = [(item.code, item.jt, item.jf, item.k) for item in instructions]

    checked_syscalls = {entry[3] for entry in encoded if entry[0] == 0x15}
    assert {5, 7, 14, 16, 52, 55, 88, 117, 198, 203, 206, 211, 242, 270, 271, 452, 463, 466}.issubset(checked_syscalls)
    assert not ({8, 9, 10} & checked_syscalls)
    assert 199 not in checked_syscalls
    assert {220, 435}.issubset(checked_syscalls)


@pytest.mark.parametrize(
    ("machine", "arch", "clone"),
    [("x86_64", 0xC000003E, 56), ("aarch64", 0xC00000B7, 220)],
)
def test_mcp_process_filter_decisions(machine: str, arch: int, clone: int) -> None:
    program = scanner_subprocess_module._linux_process_group_lockdown_instructions(machine, deny_network=True)

    def decision(syscall: int, flags: int = 0) -> int:
        # Follow the emitted branches even for ABIs or libc paths the test host never exercises.
        words = {0: syscall, 4: arch, 16: flags, 32: 0}
        index = value = 0
        while index < len(program):
            op = program[index]
            index += 1
            if op.code == 0x20:
                value = words[op.k]
            elif op.code == 0x15:
                index += op.jt if value == op.k else op.jf
            elif op.code == 0x45:
                index += op.jt if value & op.k else op.jf
            elif op.code == 0x06:
                return op.k
            else:
                pytest.fail(f"Unsupported filter instruction {op.code}")
        pytest.fail("Missing filter decision")

    denied = 0x00050001  # Linux EPERM
    assert decision(435) == (0x00050000 | errno.ENOSYS)  # clone3 must trigger libc fallback
    assert decision(clone, 0x100) == denied  # shared memory alone is insufficient
    assert decision(clone, 0x10900) == 0x7FFF0000  # thread with shared memory and signal handlers
    if machine == "x86_64":
        assert decision(57) == decision(58) == denied
    assert decision(257 if machine == "x86_64" else 56) == 0x7FFF0000  # read-only openat


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Requires Linux seccomp")
def test_linux_probe_allows_threads_but_cannot_start_another_process() -> None:
    result = run_bounded_scanner_process(
        [
            sys.executable,
            "-c",
            """
import os
import threading

try:
    child = os.fork()
except PermissionError:
    print("fork denied")
else:
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)
    raise SystemExit("unexpected child")
thread = threading.Thread(target=lambda: print("thread ran"))
thread.start()
thread.join()
""",
        ],
        env=scrubbed_scanner_env(),
        timeout_seconds=10,
        deny_network=True,
    )
    assert result.returncode == 0
    assert result.stdout.splitlines() == ["fork denied", "thread ran"]


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX resource APIs")
def test_required_probe_limits_check_kernel_readback(monkeypatch) -> None:
    import resource

    monkeypatch.setattr(sys, "platform", "linux")
    applied = {}

    def limits(resource_id):
        if resource_id == resource.RLIMIT_AS:
            return (resource.RLIM_INFINITY, resource.RLIM_INFINITY)
        return applied.get(resource_id, (4, resource.RLIM_INFINITY))

    monkeypatch.setattr(resource, "getrlimit", limits)
    monkeypatch.setattr(resource, "setrlimit", applied.__setitem__)
    with pytest.raises(RuntimeError, match="resource limit"):
        scanner_subprocess_module._apply_resource_limits(5.0, required=True)
    assert applied[resource.RLIMIT_CPU] == (4, 4)
    assert applied[resource.RLIMIT_AS] == (4 * 1024**3, 4 * 1024**3)
    scanner_subprocess_module._apply_resource_limits(5.0)


def test_cpu_limit_stays_beyond_parent_wall_deadline(monkeypatch) -> None:
    if scanner_subprocess_module._resource is None:
        pytest.skip("POSIX resource limits are unavailable")
    observed: list[tuple[int, int]] = []
    monkeypatch.setattr(
        scanner_subprocess_module,
        "_set_limit",
        lambda resource, value: observed.append((resource, value)),
    )

    scanner_subprocess_module._apply_resource_limits(1.0)

    assert (scanner_subprocess_module._resource.RLIMIT_CPU, 2) in observed
