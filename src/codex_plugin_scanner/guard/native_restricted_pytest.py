"""Bound native transport for restricted execution preparation."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .native_request_context import NativeRequestContextFailure, _call
from .runtime.restricted_pytest_model import (
    PYTEST_EXTERNAL_PYTHONPATH_REASON_CODE,
    PYTEST_INVALID_COMMAND_REASON_CODE,
    PYTEST_INVALID_WORKSPACE_REASON_CODE,
    PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
    RestrictedPytestError,
)

_REASONS = {
    "node_test_restricted_invalid_command",
    "node_test_restricted_sandbox_unavailable",
    "vitest_restricted_invalid_command",
    "vitest_restricted_dependency_unavailable",
    "inline_eval_invalid_command",
    "node_tool_invalid_command",
    "node_tool_dependency_unavailable",
    "node_build_invalid_output",
    "package_test_invalid_command",
    "git_restricted_invalid_command",
    "git_restricted_invalid_metadata",
    "git_restricted_sandbox_unavailable",
    "linux_mapping_unavailable",
    "contained_run_authorization_failed",
    "workspace_box_not_applied",
    "workspace_box_unavailable",
    PYTEST_EXTERNAL_PYTHONPATH_REASON_CODE,
    PYTEST_INVALID_COMMAND_REASON_CODE,
    PYTEST_INVALID_WORKSPACE_REASON_CODE,
    PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
}


def _wire(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value.expanduser().absolute())
    if isinstance(value, Mapping):
        return {key: _wire(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_wire(item) for item in value]
    return value


def restricted_native(operation: str, fields: Mapping[str, Any], expected: type | tuple[type, ...]) -> Any:
    # Lexical anchoring preserves the caller's cwd/home; the resident owns
    # existence, symlink, workspace and executable admission.
    inputs = dict(fields)
    if operation == "approved_node" or (
        operation in {"prepare_node", "prepare_node_tool", "prepare_vitest", "prepare_inline"}
        and inputs.get("home") is None
    ):
        inputs["home"] = Path.home()
    if operation.startswith("prepare") and inputs.get("command") and inputs["command"][0].startswith("~"):
        inputs["command"] = [str(Path(inputs["command"][0]).expanduser()), *inputs["command"][1:]]
    if operation == "environment":
        source = dict(inputs["source"])
        if "PYTHONPATH" in source:
            source["PYTHONPATH"] = os.pathsep.join(
                str(Path(item).expanduser()) if item else "" for item in source["PYTHONPATH"].split(os.pathsep)
            )
        if "VIRTUAL_ENV" in source:
            source["VIRTUAL_ENV"] = str(Path(source["VIRTUAL_ENV"]).expanduser())
        inputs["source"] = source
    search_path = os.pathsep.join(
        str(Path(item).absolute()) for item in os.environ.get("PATH", os.defpath).split(os.pathsep)
    )
    wire_input = {**_wire(inputs), "search_path": search_path}
    if operation == "prepare_inline":
        operation = "prepare_inline_scoped"
    if operation == "mapping_evidence":
        raw = json.dumps(wire_input, separators=(",", ":")).encode()
        if len(raw) > 256 * 1024 * 1024:
            raise RestrictedPytestError(
                PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Mapping index exceeds its wire budget."
            )
        try:
            with tempfile.TemporaryDirectory(prefix="hol-guard-mapping-") as directory:
                snapshot = Path(directory).resolve() / "mapping-index.json"
                descriptor = os.open(snapshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(raw)
                envelope = _request(
                    operation,
                    {
                        "mapping_snapshot": str(snapshot),
                        "decoded_bytes": len(raw),
                        "sha256": hashlib.sha256(raw).hexdigest(),
                    },
                    dict,
                )
                if (
                    set(envelope) != {"decoded_bytes", "sha256"}
                    or type(envelope["decoded_bytes"]) is not int
                    or not 0 <= envelope["decoded_bytes"] <= 32 * 1024 * 1024
                ):
                    raise ValueError("Invalid mapping result envelope.")
                descriptor = os.open(
                    snapshot.with_name("mapping-result.json"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
                with os.fdopen(descriptor, "rb") as stream:
                    status = os.fstat(stream.fileno())
                    if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid() or status.st_mode & 0o077:
                        raise ValueError("Invalid mapping result snapshot.")
                    raw = stream.read(envelope["decoded_bytes"] + 1)
                if len(raw) != envelope["decoded_bytes"] or hashlib.sha256(raw).hexdigest() != envelope["sha256"]:
                    raise ValueError("Invalid mapping result envelope.")
                value = json.loads(raw)
                if type(value) not in (expected if isinstance(expected, tuple) else (expected,)):
                    raise ValueError("Invalid mapping result reply.")
                return value
        except (OSError, ValueError, TypeError) as error:
            raise RestrictedPytestError(
                PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Mapping snapshot transport is unavailable."
            ) from error
    return _request(operation, wire_input, expected)


def _list_item(operation: str, item: Any) -> bool:
    """Whether one entry of a list reply has the shape its operation returns.

    Lists are paths, except `private_links`, which pairs each cache link the
    contained run gets with the host path it points at.
    """
    if operation == "private_links":
        return (
            type(item) is dict
            and set(item) == {"link", "target"}
            and all(isinstance(part, str) for part in item.values())
        )
    return isinstance(item, str)


def restricted_error(payload: object) -> RestrictedPytestError | None:
    if isinstance(payload, dict) and set(payload) == {"reason_code", "message"}:
        reason, message = payload["reason_code"], payload["message"]
        if isinstance(reason, str) and reason in _REASONS and isinstance(message, str) and len(message) <= 4096:
            return RestrictedPytestError(reason, message)
    return None


def contained_plan_matches(
    request: Mapping[str, object], reply: Mapping[str, object], *, deadline: float | None = None
) -> bool:
    if deadline is None:
        deadline = time.monotonic() + 9.0
    if time.monotonic() >= deadline:
        return False
    matched = _request("contained_plan_matches", {"request": request, "reply": reply}, bool, deadline=deadline)
    return matched is True and time.monotonic() < deadline


def _dispatch(operation: str, wire_input: Mapping[str, Any], *, deadline: float | None = None) -> object:
    options: dict[str, Any] = {}
    body = {"operation": operation, "input": wire_input}
    if operation in {"git_data_links_begin", "git_data_links_settle", "macos_profile"}:
        from .native_runtime import _verified_selection
        from .native_runtime_request_scope import _status_binary_unchanged
        from .runtime.restricted_workspace_git_links import _WATCH, _WATCH_FEATURE

        if (watch := _WATCH.get()) is not None:
            state, selected = watch
            if not _verified_selection(selected, _WATCH_FEATURE) or not _status_binary_unchanged(selected):
                return NativeRequestContextFailure("native_request_context_transport_failed")
            return _call(
                {"kind": "restricted_pytest", "body": body},
                source="direct_command",
                guard_home=state,
                budget_ms=9_000,
                deadline=time.monotonic() + 9.0,
                selected=selected,
            )
    if operation in {"contained_expectation", "contained_run_directory", "contained_plan_matches"}:
        from .mdm.runtime_request import runtime_answer
        from .native_runtime import _verified_selection, native_runtime_status

        # Select before sending any input. A refusal or malformed answer from
        # either verifier is final. The resident still supplies every decision.
        status = native_runtime_status() if deadline is None else native_runtime_status(deadline_monotonic=deadline)
        if deadline is not None:
            if time.monotonic() >= deadline:
                return NativeRequestContextFailure("native_request_context_transport_failed")
            options.update(deadline=deadline, selected=status)
        feature = "contained-plan-binding-v1" if operation == "contained_plan_matches" else "contained-verification-v1"
        if _verified_selection(status) is None:
            return NativeRequestContextFailure("native_request_context_transport_failed")
        if _verified_selection(status, feature) is None:
            return runtime_answer(
                feature,
                "contained-verification",
                body,
                output_limit=2 * 1024 * 1024,
                timeout_seconds=9.0 if deadline is None else None,
                deadline=deadline,
                bounded_input=True,
                allow_bundled_helper=True,
            )
    return _call(
        {"kind": "restricted_pytest", "body": body},
        source="direct_command",
        guard_home=None,
        budget_ms=9_000,
        **options,
    )


def _request(
    operation: str, wire_input: Mapping[str, Any], expected: type | tuple[type, ...], *, deadline: float | None = None
) -> Any:
    try:
        if deadline is None:
            payload = _dispatch(operation, wire_input)
        else:
            payload = _dispatch(operation, wire_input, deadline=deadline)
    except (OSError, RuntimeError, TypeError, ValueError):
        payload = NativeRequestContextFailure("native_request_context_transport_failed")
    failure = restricted_error(payload)
    if failure is not None:
        raise failure
    if isinstance(payload, dict) and set(payload) == {"value"}:
        value = payload["value"]
        if type(value) in (expected if isinstance(expected, tuple) else (expected,)):
            if (
                type(value) is list
                and operation not in {"bun_vitest_invocation", "tsx_test_invocation", "mapping_evidence", "mapping_elf"}
                and not all(_list_item(operation, item) for item in value)
            ) or (expected is dict and not all(isinstance(key, str) for key in value)):
                pass
            else:
                return value
    code = payload.code if isinstance(payload, NativeRequestContextFailure) else "invalid_reply"
    raise RestrictedPytestError(
        PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
        f"Native restricted execution preparation is unavailable ({code}); execution was not started.",
    )


def _restricted_backend_path() -> str | None:
    """Select one supervisor before dispatch, keeping the resident pinned."""
    from .native_runtime import _verified_selection, native_bundled_helper_status, native_runtime_status

    status = native_runtime_status()
    if _verified_selection(status) is None:
        return None
    feature = "restricted-backend-v1"
    selected = _verified_selection(status, feature)
    if selected is None:
        helper = native_bundled_helper_status(deadline_monotonic=time.monotonic() + 5)
        selected = _verified_selection(helper, feature)
    return os.fspath(selected[0].path) if selected is not None else None


def run_restricted_backend(fields: Mapping[str, Any]) -> dict[str, Any]:
    from .codex_hook_launch_runtime import launcher_popen_options
    from .native_runtime import _isolated_environment

    if threading.current_thread() is not threading.main_thread():
        raise RestrictedPytestError(
            PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
            "Restricted execution requires the main thread for signal forwarding; execution was not started.",
        )
    path = _restricted_backend_path()
    if path is None:
        raise RestrictedPytestError(
            PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
            "Native restricted execution is unavailable; execution was not started.",
        )
    body = json.dumps(_wire(fields), separators=(",", ":")).encode() + b"\n"
    if len(body) > 16 * 1024 * 1024:
        raise RestrictedPytestError(
            PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Restricted execution request is too large."
        )
    chunks: list[bytes] = []
    handlers = {}
    try:
        with subprocess.Popen(
            [path, "restricted-backend", "--stdin"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            env=_isolated_environment(),
            **launcher_popen_options(),
        ) as process:
            stdin, stdout = process.stdin, process.stdout
            assert stdin is not None and stdout is not None

            def read_answer() -> None:
                with contextlib.suppress(OSError, ValueError):
                    answer = bytearray()
                    while len(answer) <= 12 * 1024 * 1024:
                        chunk = stdout.read(min(65536, 12 * 1024 * 1024 + 1 - len(answer)))
                        if not chunk:
                            break
                        answer.extend(chunk)
                    chunks.append(bytes(answer))

            write_errors: list[Exception] = []

            def write_request() -> None:
                try:
                    remaining = memoryview(body)
                    while remaining:
                        written = stdin.write(remaining)
                        if not written:
                            raise OSError("Native supervisor request pipe closed.")
                        remaining = remaining[written:]
                except (OSError, ValueError) as error:
                    write_errors.append(error)

            def forward_signal(signum: int, _frame: object) -> None:
                with contextlib.suppress(OSError, ValueError):
                    os.write(stdin.fileno(), f"{signum}\n".encode())

            reader = threading.Thread(target=read_answer, daemon=True)
            writer = threading.Thread(target=write_request, daemon=True)
            reader_started = writer_started = False
            try:
                try:
                    reader.start()
                    reader_started = True
                    writer.start()
                    writer_started = True
                except RuntimeError as error:
                    raise OSError("Native supervisor transport thread is unavailable.") from error
                writer.join(timeout=10)
                if writer.is_alive():
                    raise subprocess.TimeoutExpired("restricted-backend request", 10)
                if write_errors:
                    raise write_errors[0]
                for signum in (signal.SIGINT, signal.SIGTERM):
                    handlers[signum] = signal.signal(signum, forward_signal)
                process.wait(timeout=float(fields["timeout_seconds"]) + 10)
            finally:
                for signum, handler in handlers.items():
                    signal.signal(signum, handler)
                if writer_started and writer.is_alive() and process.poll() is None:
                    # A pending write can hold the Windows descriptor lock.
                    # Reap the supervisor before closing its request stream.
                    process.kill()
                    process.wait(timeout=5)
                with contextlib.suppress(OSError):
                    stdin.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                if writer_started:
                    writer.join(timeout=1)
                if reader_started:
                    reader.join(timeout=1)
            if process.returncode != 0 or not chunks or len(chunks[0]) > 12 * 1024 * 1024:
                raise ValueError("invalid native supervisor response")
        result = json.loads(chunks[0])
        if (
            isinstance(result, dict)
            and set(result) == {"reason_code", "message"}
            and result["reason_code"] == PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE
            and isinstance(result["message"], str)
        ):
            raise RestrictedPytestError(result["reason_code"], result["message"])
        return _backend_result(result)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        raise RestrictedPytestError(
            PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
            "Native restricted execution did not return a valid result; no Python fallback was run.",
        ) from error


def _backend_result(result: Any) -> dict[str, Any]:
    if (
        not isinstance(result, dict)
        or set(result) != {"schema", "exit_code", "timed_out", "stdout", "stderr", "write_denied"}
        or result["schema"] != "guard-restricted-backend-result.v1"
        or type(result["exit_code"]) is not int
        or not 0 <= result["exit_code"] <= 2**32 - 1
        or type(result["timed_out"]) is not bool
        or type(result["write_denied"]) is not bool
    ):
        raise ValueError("invalid native supervisor response")
    for name in ("stdout", "stderr"):
        stream = result[name]
        if (
            not isinstance(stream, dict)
            or set(stream) != {"base64", "text", "truncated"}
            or not isinstance(stream["base64"], str)
            or not isinstance(stream["text"], str)
            or len(stream["text"]) > 1024 * 1024 + 128
            or type(stream["truncated"]) is not bool
        ):
            raise ValueError("invalid native supervisor stream")
        raw = base64.b64decode(stream["base64"], validate=True)
        if len(raw) > 1024 * 1024:
            raise ValueError("invalid native supervisor stream bound")
        stream["bytes"] = raw
    return result


def contained_target(command: str, *, cwd: Path | None = None, home_dir: Path | None = None) -> str | None:
    """The command the pre-tool pass answered for, when it read through the call's own wrapping.

    The native scan owns the reading: a trailing subshell or brace group is the
    command list inside it, and an activation has to resolve to a marked
    environment's own script, its text has to bound the programs it can run,
    and only then does the command after it carry the verdict. A bounded inline
    shell such as ``bash -ec 'pytest -q'`` is the script it holds.
    """
    try:
        value = restricted_native(
            "contained_target",
            {"text": command, "cwd": cwd, "home": home_dir},
            (str, type(None)),
        )
    except RestrictedPytestError:
        return None
    return value if isinstance(value, str) else None


def native_launch_plan(
    operation: str,
    command,
    *,
    workspace: Path,
    cwd: Path,
    home_dir: Path | None = None,
    platform: str,
    backend_executable: Path | None,
    profile: str | tuple[str, ...],
):
    """Decode a profile-bound native plan without recalculating admission."""
    result = restricted_native(
        operation,
        {
            "command": [str(item) for item in command],
            "workspace": workspace,
            "cwd": cwd,
            "home": home_dir,
            "platform": platform,
            "backend_executable": backend_executable,
        },
        dict,
    )
    return decode_native_plan(result, (profile,) if isinstance(profile, str) else profile)


def decode_native_plan(result: dict[str, Any], profiles: tuple[str, ...]):
    """Decode one profile-bound native DTO for every contained runner."""
    from .runtime.restricted_pytest_model import READ_ONLY_ROOT_PROFILES, RestrictedPytestPlan

    scalars = {"profile_version", "backend", "backend_executable", "workspace", "cwd", "executable"}
    arrays = {"command", "allowed_executables", "denied_capabilities"}
    # Only a plan that runs Git grants read-only roots: its linked worktree
    # metadata. A Git plan always names them; an inline program only when it
    # runs Git from a linked worktree.
    profile_version = result.get("profile_version")
    if profile_version == "git-readonly-v1" or (
        profile_version in READ_ONLY_ROOT_PROFILES and "read_only_roots" in result
    ):
        arrays.add("read_only_roots")
    # Only a native build plan names the directories it may write.
    if result.get("profile_version") == "node-build-output-v1" and "output_roots" in result:
        arrays.add("output_roots")
    if (
        set(result) != scalars | arrays
        or any(not isinstance(result[key], str) for key in scalars)
        or any(not isinstance(result[key], list) or not all(isinstance(v, str) for v in result[key]) for key in arrays)
        or result["profile_version"] not in profiles
        or not (
            result["backend"] in {"macos-seatbelt", "linux-bubblewrap"}
            # The Windows runner contains an installed Python interpreter, a
            # virtual environment's own interpreter running the project's
            # tests, or a staged local Node tool: a Vite build, a lint,
            # typecheck or format check, or a test run (Vitest, Jest or
            # node --test); only the build publishes anything back.
            or (
                result["backend"] == "windows-appcontainer"
                and sys.platform == "win32"
                and result["profile_version"]
                in {
                    "python-eval-readonly-v1",
                    "node-eval-readonly-v1",
                    "node-build-output-v1",
                    "node-tool-readonly-v1",
                    "vitest-readonly-v1",
                    "node-test-readonly-v1",
                    "pytest-readonly-v2",
                }
            )
        )
        or not result["command"]
        or not result["allowed_executables"]
    ):
        raise RestrictedPytestError(PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, "Invalid native restricted launch plan.")
    return RestrictedPytestPlan(
        profile_version=result["profile_version"],
        backend=result["backend"],
        backend_executable=Path(result["backend_executable"]),
        workspace=Path(result["workspace"]),
        cwd=Path(result["cwd"]),
        executable=Path(result["executable"]),
        command=tuple(result["command"]),
        allowed_executables=tuple(Path(v) for v in result["allowed_executables"]),
        denied_capabilities=tuple(result["denied_capabilities"]),
        read_only_roots=tuple(Path(v) for v in result.get("read_only_roots", ())),
        output_roots=tuple(Path(v) for v in result.get("output_roots", ())),
    )
