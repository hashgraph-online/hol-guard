"""One JSON request to a native runtime command on behalf of an MDM module."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from ..strict_json_pairs import unique_json_object

_STATUS_TIMEOUT_SECONDS = 10.0
# Same line cap as guard-runtime's hook_launch_cli.rs, not the child op's
# own stdin cap. No caller may opt into widening this launcher limit.
_LAUNCHER_REQUEST_LIMIT = 16 * 1024 * 1024


def _launcher_request_fits(
    path: Path, command: str, environment: Mapping[str, str], escaped_input_upper_bound: int
) -> bool:
    # The launch request carries input_text already escaped as a JSON string
    # by the caller's preflight estimate. All other string values use ASCII
    # JSON as well (at most 12 bytes per code point), including executable/cwd,
    # command flag and isolated environment. Fixed keys, scalar fields, JSON
    # delimiters and the timeout_millis suffix fit within the 1024-byte margin.
    paths_and_args = 12 * (2 * len(str(path)) + len(command) + len("--stdin"))
    env = sum(8 + 12 * (len(key) + len(value)) for key, value in environment.items())
    return 0 <= escaped_input_upper_bound <= _LAUNCHER_REQUEST_LIMIT - 1024 - paths_and_args - env


@dataclass(frozen=True, slots=True)
class RequestWithFeatures:
    """Build a wire request using the selected runtime's capabilities."""

    build: Callable[[tuple[str, ...]], Mapping[str, object] | str | None]


def runtime_answer(
    feature: str,
    command: str,
    request: Mapping[str, object] | str | Callable[[], Mapping[str, object] | str | None] | RequestWithFeatures,
    *,
    output_limit: int | Callable[[tuple[str, ...]], int],
    timeout_seconds: float | None = None,
    deadline: float | None = None,
    status_timeout_seconds: float = _STATUS_TIMEOUT_SECONDS,
    extra_features: tuple[str, ...] = (),
    stop_event: threading.Event | None = None,
    allow_windows_breakaway: bool = False,
    environment_keys: tuple[str, ...] = (),
    on_dispatch: Callable[[], None] | None = None,
    bounded_input: bool = False,
    allow_bundled_helper: bool = False,
    launcher_escaped_input_upper_bound: int | None = None,
    required_runtime_sha256: str | None = None,
    reject_duplicate_reply_keys: bool = False,
) -> dict[str, object] | None:
    """The runtime's JSON object answer to one request.

    `None` when no compatible runtime offers `feature` or its answer is not a
    JSON object. A caller that maps an unencodable request to its own error
    passes the encoded text, so runtime faults never read as bad input. A
    `deadline` bounds the status check and the command together; without one
    the command gets `timeout_seconds` of its own. `RequestWithFeatures`
    lets a caller select a wire format for the same runtime that will receive
    it. The status check alone never takes longer than `status_timeout_seconds`.
    A callable request is
    built after the status check, so it can size itself to what is left of
    the deadline; it returns `None` to send nothing. Setting `stop_event`
    kills the command and answers `None`. `environment_keys` names variables
    the command inherits beyond the isolated environment. `on_dispatch` runs
    after preflight, when the request is handed to the process transport.
    If supplied, launcher_escaped_input_upper_bound is a conservative bound
    of the request's encoded bytes as a JSON string inside hook-launch. Before
    the request builder selects native execution, its budget is checked with
    the selected executable and the same isolated environment used to launch.
    Local control commands may opt into a manifest-verified bundled helper
    when the selected resident's executable lacks the required features.
    A required runtime digest binds dispatch to an already verified executable.
    """

    from ..native_process_stop_scope import native_process_stop_requested
    from ..native_runtime import (
        _isolated_environment_with,
        _run_native_process,
        native_bundled_helper_status,
        native_runtime_status,
    )

    if native_process_stop_requested():
        return None
    status_deadline = time.monotonic() + status_timeout_seconds
    status_deadline = status_deadline if deadline is None else min(deadline, status_deadline)
    features = (feature, *extra_features)
    status = native_runtime_status(deadline_monotonic=status_deadline)
    if allow_bundled_helper and (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or any(name not in status.capabilities.features for name in features)
    ):
        status = native_bundled_helper_status(deadline_monotonic=status_deadline)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or any(name not in status.capabilities.features for name in features)
        or (required_runtime_sha256 is not None and status.identity.sha256 != required_runtime_sha256)
    ):
        return None
    isolated_environment_snapshot: dict[str, str] | None = None
    if launcher_escaped_input_upper_bound is not None:
        isolated_environment_snapshot = _isolated_environment_with(environment_keys)
        if not _launcher_request_fits(
            status.identity.path, command, isolated_environment_snapshot, launcher_escaped_input_upper_bound
        ):
            return None
    if isinstance(request, RequestWithFeatures):
        built = request.build(status.capabilities.features)
    elif callable(request):
        built = request()
    else:
        built = request
    if built is None:
        return None
    input_text = built if isinstance(built, str) else json.dumps(built, sort_keys=True)
    if deadline is not None:
        timeout_seconds = deadline - time.monotonic()
    if timeout_seconds is None or timeout_seconds <= 0:
        return None
    options: dict[str, Any] = {}
    if isolated_environment_snapshot is not None:
        options["isolated_environment_snapshot"] = isolated_environment_snapshot
    if bounded_input:
        options["bounded_input_deadline"] = time.monotonic() + timeout_seconds if deadline is None else deadline
    if stop_event is not None:
        options["stop_event"] = stop_event
    if environment_keys:
        options["environment_keys"] = environment_keys
    if allow_windows_breakaway:
        # A daemon it launches must outlive the job that contains this call:
        # the job may let it break away, and closing it does not kill it.
        options["allow_windows_breakaway"] = True
        options["windows_kill_on_job_close"] = False
    if on_dispatch is not None:
        on_dispatch()
    output = _run_native_process(
        status.identity.path,
        (command, "--stdin"),
        input_text=input_text,
        timeout_seconds=timeout_seconds,
        output_limit=output_limit(status.capabilities.features) if callable(output_limit) else output_limit,
        **options,
    )
    if output is None:
        return None
    try:
        hook = unique_json_object if reject_duplicate_reply_keys else None
        answer = cast(object, json.loads(output, object_pairs_hook=hook))
    except ValueError:
        return None
    except RecursionError:
        if not reject_duplicate_reply_keys:
            raise
        return None
    return cast(dict[str, object], answer) if isinstance(answer, dict) else None


def terminal_plan_status(plan: Mapping[str, object], contract: Mapping[str, Any]) -> int | None:
    """Run a packaged foreground prompt, keeping the terminal out of JSON transport."""
    from ..native_runtime import (
        _isolated_environment,
        _run_native_process,
        native_bundled_helper_status,
        native_runtime_status,
    )

    encoded = json.dumps(plan, ensure_ascii=True, separators=(",", ":"))
    large = len(encoded) > contract["inline_limit"]
    if len(encoded) > contract["scope_limit"]:
        return None
    required = contract["features"][int(large)]
    try:
        for provider in (native_runtime_status, native_bundled_helper_status):
            runtime = provider(deadline_monotonic=time.monotonic() + 5)
            # Development overrides cannot attest to terminal presence.
            if (
                runtime.available
                and runtime.compatible
                and runtime.manifest is not None
                and runtime.identity is not None
                and runtime.capabilities is not None
                and set(required).issubset(runtime.capabilities.features)
            ):
                executable = runtime.identity.path
                break
        else:
            return None
        command = contract["command"]
        args = [contract["inline_flag"], encoded]
        if large:
            if not sys.stdin or not sys.stdin.isatty():
                return int(contract["nonterminal"])
            scope = _run_native_process(
                executable,
                (command, contract["scope_flag"]),
                input_text=encoded,
                timeout_seconds=contract["scope_timeout"],
                output_limit=contract["inline_limit"],
            )
            if not scope or not scope.strip() or scope.startswith("-"):
                return None
            args = [scope]
        sys.stdout.flush()
        sys.stderr.flush()
        return subprocess.run(
            [str(executable), command, *args], cwd=executable.parent, env=_isolated_environment(), check=False
        ).returncode
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return None


def runtime_offers(
    feature: str,
    *,
    status_timeout_seconds: float = _STATUS_TIMEOUT_SECONDS,
    runtime_version: str | None = None,
    allow_bundled_helper: bool = False,
) -> bool:
    """Whether a compatible runtime offers `feature`, without asking it anything."""

    from ..native_runtime import native_bundled_helper_status, native_runtime_status

    deadline = time.monotonic() + status_timeout_seconds
    providers = (
        (native_runtime_status, native_bundled_helper_status) if allow_bundled_helper else (native_runtime_status,)
    )
    for provider in providers:
        status = provider(deadline_monotonic=deadline)
        if (
            status.available
            and status.compatible
            and status.identity is not None
            and status.capabilities is not None
            and (runtime_version is None or status.capabilities.runtime_version == runtime_version)
            and feature in status.capabilities.features
        ):
            return True
    return False
