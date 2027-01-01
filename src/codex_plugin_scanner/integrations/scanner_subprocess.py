"""Bounded subprocess execution for optional third-party scanners."""

from __future__ import annotations

import ctypes
import errno
import json
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import BinaryIO, cast

from .scanner_process_io import (
    _MAX_SCANNER_MEMORY_BYTES,
    _decode_scanner_output,
    _finish_bounded_drain,
    _remaining_deadline,
    _run_stdin_exchange,
    _run_windows_scanner_through_native,
    _start_bounded_drain,
    _terminate_process_group,
    _wait_for_posix_leader_without_reaping,
)
from .scanner_process_io import (
    MAX_SCANNER_OUTPUT_BYTES as MAX_SCANNER_OUTPUT_BYTES,
)
from .scanner_process_io import (
    ScannerProcessResult as ScannerProcessResult,
)

if os.name == "posix":
    import resource as _resource
else:
    _resource = None

_MACOS_SCANNER_SANDBOX = "(version 1)(allow default)(deny process-fork)"
_MACOS_MCP_SANDBOX = "(version 1)(allow default)(deny process-fork)(deny network*)(deny file-write*)"
_POSIX_LOCKDOWN_BOOTSTRAP = (
    "from codex_plugin_scanner.integrations.scanner_subprocess import "
    "_exec_posix_scanner_with_lockdown; _exec_posix_scanner_with_lockdown()"
)
_INHERITED_RUNTIME_ENV = frozenset(
    {
        "COLORTERM",
        "COMSPEC",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LOGNAME",
        "NO_COLOR",
        "PATH",
        "PATHEXT",
        "PYTHONIOENCODING",
        "SHELL",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
        "SYSTEMROOT",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "USER",
        "WINDIR",
    }
)


class _SockFilter(ctypes.Structure):
    _fields_ = (
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint32),
    )


class _SockFprog(ctypes.Structure):
    _fields_ = (("length", ctypes.c_ushort), ("filters", ctypes.POINTER(_SockFilter)))


def scrubbed_scanner_env(
    *,
    explicit: Mapping[str, str] | None = None,
    allowed_secret_names: frozenset[str] = frozenset(),
) -> dict[str, str]:
    allowed = _INHERITED_RUNTIME_ENV | allowed_secret_names
    env = {key: value for key, value in os.environ.items() if key in allowed}
    if explicit:
        env.update(explicit)
    return env


def _validated_scanner_argv(argv: Sequence[str]) -> list[str]:
    """Return argv with an absolute executable and intact data arguments."""

    command = list(argv)
    if not command or not all(isinstance(value, str) for value in command):
        raise ValueError("scanner command must be a non-empty string argv")
    if any("\x00" in value for value in command):
        raise ValueError("scanner command arguments cannot contain NUL bytes")
    executable = Path(command[0])
    if not executable.is_absolute():
        raise ValueError("scanner executable must use an absolute path")
    try:
        resolved_executable = executable.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("scanner executable could not be resolved") from exc
    if not resolved_executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError("scanner executable must be an executable file")
    # Preserve an absolute venv launcher path instead of replacing it with its
    # base-interpreter symlink target; Python uses that path to discover pyvenv.cfg.
    command[0] = str(executable)
    return command


def run_bounded_scanner_process(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout_seconds: float,
    input_text: str | None = None,
    deny_network: bool = False,
    stdin_close_markers: Sequence[str] = (),
    stdin_exchange: Callable[[bytes], tuple[bytes, bool]] | None = None,
    stdin_exchange_deadline: Callable[[float], None] | None = None,
) -> ScannerProcessResult:
    if stdin_exchange_deadline is not None and stdin_exchange is None:
        raise ValueError("Scanner exchange deadline requires a stdin exchange")
    command = _validated_scanner_argv(argv)
    if stdin_exchange is not None and (input_text is None or stdin_close_markers or os.name != "posix"):
        raise ValueError("Scanner stdin exchange requires initial input and a POSIX launcher")
    with tempfile.TemporaryDirectory(prefix="hol-guard-scanner-") as working_directory:
        if os.name == "nt":
            return _run_windows_scanner_through_native(
                command,
                env=env,
                timeout_seconds=timeout_seconds,
                working_directory=Path(working_directory),
                input_text=input_text,
                stdin_close_markers=stdin_close_markers,
                deny_network=deny_network,
            )
        process = _spawn_scanner_process(
            command,
            env=env,
            timeout_seconds=timeout_seconds,
            working_directory=Path(working_directory),
            input_text=input_text,
            deny_network=deny_network,
        )
        stdout_buffer = bytearray()
        stderr_buffer = bytearray()
        stdout_thread = _start_bounded_drain(cast(BinaryIO | None, process.stdout), stdout_buffer)
        stderr_thread = _start_bounded_drain(cast(BinaryIO | None, process.stderr), stderr_buffer)
        deadline = time.monotonic() + timeout_seconds
        timed_out = False
        try:
            if process.stdin is not None:
                try:
                    if input_text is not None and stdin_exchange is not None:
                        if stdin_exchange_deadline is not None:
                            stdin_exchange_deadline(deadline)
                        timed_out = _run_stdin_exchange(
                            process.stdin.fileno(),
                            input_text.encode("utf-8"),
                            stdout_buffer,
                            stdout_thread,
                            deadline,
                            stdin_exchange,
                        )
                    elif input_text is not None:
                        process.stdin.write(input_text.encode("utf-8"))
                        process.stdin.flush()
                        while stdin_close_markers and time.monotonic() < deadline:
                            captured = _decode_scanner_output(bytes(stdout_buffer))
                            normalized = captured.replace(": ", ":")
                            if all(marker in normalized for marker in stdin_close_markers):
                                break
                            time.sleep(0.01)
                except (BrokenPipeError, OSError):
                    pass
                finally:
                    process.stdin.close()
            timed_out = timed_out or not _wait_for_posix_leader_without_reaping(process, deadline)
            _terminate_process_group(process)
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate_process_group(process)
            try:
                process.wait(timeout=max(_remaining_deadline(deadline), 0.1))
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        finally:
            # A scanner leader may exit while descendants retain the captured
            # pipes. Close the whole sandbox before waiting for EOF.
            try:
                if process.returncode is None:
                    _terminate_process_group(process)
                    process.wait(timeout=1)
            finally:
                _finish_bounded_drain(stdout_thread, cast(BinaryIO | None, process.stdout), deadline)
                _finish_bounded_drain(stderr_thread, cast(BinaryIO | None, process.stderr), deadline)
        stdout_bytes = bytes(stdout_buffer)
        stderr_bytes = bytes(stderr_buffer)
        stdout = _decode_scanner_output(stdout_bytes)
        stderr = _decode_scanner_output(stderr_bytes)
    if process.returncode is None:
        raise RuntimeError("scanner subprocess was not reaped")
    return ScannerProcessResult(process.returncode, stdout, stderr, timed_out, stdout_bytes, stderr_bytes)


def _spawn_scanner_process(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout_seconds: float,
    working_directory: Path,
    input_text: str | None,
    deny_network: bool,
) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        _scanner_argv_with_posix_lockdown(argv, deny_network=deny_network),
        cwd=working_directory,
        env=dict(env),
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        preexec_fn=(lambda: _apply_resource_limits(timeout_seconds, required=deny_network))
        if os.name == "posix"
        else None,
    )


def _scanner_argv_with_posix_lockdown(argv: Sequence[str], *, deny_network: bool = False) -> list[str]:
    command = list(argv)
    if sys.platform == "darwin":
        sandbox_exec = Path("/usr/bin/sandbox-exec")
        if not sandbox_exec.is_file():
            raise OSError("macOS scanner process sandbox is unavailable")
        profile = _MACOS_MCP_SANDBOX if deny_network else _MACOS_SCANNER_SANDBOX
        return [str(sandbox_exec), "-p", profile, *command]
    if sys.platform.startswith("linux"):
        return [
            sys.executable,
            "-I",
            "-c",
            _POSIX_LOCKDOWN_BOOTSTRAP,
            json.dumps({"argv": command, "deny_network": deny_network}),
        ]
    if deny_network:
        raise OSError("network-denied subprocess containment is unavailable on this platform")
    return command


def _exec_posix_scanner_with_lockdown() -> None:
    if len(sys.argv) != 2:
        raise RuntimeError("scanner lockdown bootstrap requires one argv payload")
    payload = json.loads(sys.argv[1])
    if isinstance(payload, list):
        command = payload
        deny_network = False
    elif isinstance(payload, dict):
        command = payload.get("argv")
        deny_network = payload.get("deny_network") is True
    else:
        command = None
        deny_network = False
    if not isinstance(command, list) or not command or not all(isinstance(value, str) for value in command):
        raise RuntimeError("scanner lockdown bootstrap received invalid argv")
    try:
        command = _validated_scanner_argv(command)
    except ValueError as exc:
        raise RuntimeError("scanner lockdown bootstrap received unsafe argv") from exc
    if sys.platform.startswith("linux"):
        _install_linux_process_group_lockdown(deny_network=deny_network)
    os.execve(command[0], command, os.environ)


def _install_linux_process_group_lockdown(*, deny_network: bool = False) -> None:
    instructions = _linux_process_group_lockdown_instructions(platform.machine().lower(), deny_network=deny_network)
    filter_array = (_SockFilter * len(instructions))(*instructions)
    program = _SockFprog(len(instructions), filter_array)
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    prctl.restype = ctypes.c_int
    if prctl(38, 1, 0, 0, 0) != 0 or prctl(22, 2, ctypes.addressof(program), 0, 0) != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number))


def _linux_process_group_lockdown_instructions(machine: str, *, deny_network: bool = False) -> tuple[_SockFilter, ...]:
    architecture_contract = {
        "aarch64": (0xC00000B7, (154, 157), False),
        "arm64": (0xC00000B7, (154, 157), False),
        "x86_64": (0xC000003E, (109, 112), True),
    }.get(machine)
    if architecture_contract is None:
        raise OSError(f"unsupported Linux scanner containment architecture: {machine}")
    audit_architecture, syscall_numbers, reject_x32 = architecture_contract
    bpf_load_word = 0x20
    bpf_jump_equal = 0x15
    bpf_jump_bits_set = 0x45
    bpf_return = 0x06
    seccomp_allow = 0x7FFF0000
    seccomp_errno = 0x00050000 | errno.EPERM
    seccomp_kill_process = 0x80000000
    instructions = [
        _SockFilter(bpf_load_word, 0, 0, 4),
        _SockFilter(bpf_jump_equal, 1, 0, audit_architecture),
        _SockFilter(bpf_return, 0, 0, seccomp_kill_process),
        _SockFilter(bpf_load_word, 0, 0, 0),
    ]
    if reject_x32:
        instructions.extend(
            (
                _SockFilter(bpf_jump_bits_set, 0, 1, 0x40000000),
                _SockFilter(bpf_return, 0, 0, seccomp_kill_process),
            )
        )
    denied_syscalls = list(syscall_numbers)
    if deny_network and machine == "x86_64":
        denied_syscalls.extend((57, 58))  # fork, vfork
        denied_syscalls.extend((41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 288, 299, 307))
    elif deny_network and machine in {"aarch64", "arm64"}:
        denied_syscalls.extend((198, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 242, 243, 269))
    if deny_network:
        denied_syscalls.extend((425, 426, 427))
        denied_syscalls.extend(_linux_file_mutation_syscalls(machine))
    for syscall_number in denied_syscalls:
        instructions.extend(
            (
                _SockFilter(bpf_jump_equal, 0, 1, syscall_number),
                _SockFilter(bpf_return, 0, 0, seccomp_errno),
            )
        )
    if deny_network:
        # clone3 flags are behind a pointer. ENOSYS lets libc retry with inspectable clone flags.
        clone = 56 if machine == "x86_64" else 220
        instructions.extend(
            (
                _SockFilter(bpf_jump_equal, 0, 1, 435),
                _SockFilter(bpf_return, 0, 0, 0x00050000 | errno.ENOSYS),
                _SockFilter(bpf_jump_equal, 0, 4, clone),
                _SockFilter(bpf_load_word, 0, 0, 16),  # low word of args[0]
                _SockFilter(bpf_jump_bits_set, 1, 0, 0x00010000),  # CLONE_THREAD
                _SockFilter(bpf_return, 0, 0, seccomp_errno),
                _SockFilter(bpf_return, 0, 0, seccomp_allow),
            )
        )
        instructions.extend(_linux_write_flag_denials(machine, seccomp_errno))
    instructions.append(_SockFilter(bpf_return, 0, 0, seccomp_allow))
    return tuple(instructions)


def _linux_file_mutation_syscalls(machine: str) -> tuple[int, ...]:
    if machine == "x86_64":
        return (
            76,
            82,
            83,
            84,
            85,
            86,
            87,
            88,
            90,
            91,
            92,
            93,
            94,
            95,
            101,
            132,
            133,
            188,
            189,
            190,
            197,
            198,
            199,
            235,
            258,
            259,
            260,
            261,
            263,
            264,
            265,
            266,
            268,
            280,
            310,
            311,
            316,
            437,
            442,
            452,
            463,
            466,
        )
    if machine in {"aarch64", "arm64"}:
        return (
            5,
            6,
            7,
            14,
            15,
            16,
            33,
            34,
            35,
            36,
            37,
            38,
            45,
            46,
            47,
            52,
            53,
            54,
            55,
            88,
            117,
            270,
            271,
            276,
            437,
            442,
            452,
            463,
            466,
        )
    return ()


def _linux_write_flag_denials(machine: str, seccomp_errno: int) -> list[_SockFilter]:
    if machine == "x86_64":
        open_syscalls = ((2, 24), (257, 32), (437, 32))
    elif machine in {"aarch64", "arm64"}:
        open_syscalls = ((56, 32), (437, 32))
    else:
        return []
    bpf_load_argument = 0x20
    bpf_jump_equal = 0x15
    bpf_jump_bits_set = 0x45
    bpf_return = 0x06
    write_flags = 0x400643
    instructions: list[_SockFilter] = []
    for syscall_number, argument_offset in open_syscalls:
        instructions.extend(
            (
                _SockFilter(bpf_jump_equal, 0, 3, syscall_number),
                _SockFilter(bpf_load_argument, 0, 0, argument_offset),
                _SockFilter(bpf_jump_bits_set, 0, 1, write_flags),
                _SockFilter(bpf_return, 0, 0, seccomp_errno),
            )
        )
    return instructions


def _apply_resource_limits(timeout_seconds: float, *, required: bool = False) -> None:
    if _resource is None:
        if required:
            raise RuntimeError("Resource limits unavailable")
        return
    # Keep the CPU ceiling beyond the wall deadline so the parent consistently
    # classifies deadline exhaustion as a timeout instead of a generic signal exit.
    cpu_seconds = max(1, math.ceil(timeout_seconds) + 1)
    limits = [
        (_resource.RLIMIT_CPU, cpu_seconds),
        (_resource.RLIMIT_FSIZE, MAX_SCANNER_OUTPUT_BYTES),
        (_resource.RLIMIT_NOFILE, 256),
    ]
    # Darwin exposes RLIMIT_AS but can reject even a valid address space cap.
    if sys.platform.startswith("linux"):
        limits.append((_resource.RLIMIT_AS, _MAX_SCANNER_MEMORY_BYTES))
    elif hasattr(_resource, "RLIMIT_AS"):
        _set_limit(_resource.RLIMIT_AS, _MAX_SCANNER_MEMORY_BYTES)
    for resource_name, requested in limits:
        if not _set_limit(resource_name, requested) and required:
            raise RuntimeError("Required scanner resource limit unavailable")


def _set_limit(resource_name: int, requested: int) -> bool:
    if _resource is None:
        return False
    try:
        soft, hard = _resource.getrlimit(resource_name)
        effective = min(value for value in (requested, soft, hard) if value != _resource.RLIM_INFINITY)
        _resource.setrlimit(resource_name, (effective, effective))
        return _resource.getrlimit(resource_name) == (effective, effective)
    except (OSError, ValueError):
        return False
