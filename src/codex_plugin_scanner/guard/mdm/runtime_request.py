"""One JSON request to a native runtime command on behalf of an MDM module."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

_STATUS_TIMEOUT_SECONDS = 10.0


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
    Local control commands may opt into a manifest-verified bundled helper
    when the selected resident's executable lacks the required features.
    """

    from ..native_process_stop_scope import native_process_stop_requested
    from ..native_runtime import _run_native_process, native_bundled_helper_status, native_runtime_status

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
    try:
        answer = cast(object, json.loads(output)) if output is not None else None
    except ValueError:
        return None
    return cast(dict[str, object], answer) if isinstance(answer, dict) else None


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
