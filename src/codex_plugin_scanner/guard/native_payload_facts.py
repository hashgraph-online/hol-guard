"""Resident-owned projections of incoming hook payloads.

The Python control plane uses this bridge only to obtain facts the Rust
resident already normalizes. It does not classify or reinterpret the reply.
Compatibility-only harness metadata stays nested in the payload projection so
older residents can ignore it without rejecting the request envelope. Ordinary
reviews receive their launch identity directly from the edge.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple, cast

from .mdm.runtime_request import RequestWithFeatures, runtime_answer
from .native_execution import _resident_request
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

_FEATURE = "hook-payload-facts-v1"
_REQUEST_SCHEMA = "guard-hook-payload-facts-request.v1"
_RESULT_SCHEMA = "guard-hook-payload-facts-result.v1"
_PAYLOAD_FACTS_MAX_REQUEST_BYTES = 6 * 1024 * 1024
_HOOK_EVENT_KEYS = ("event", "eventName", "hook_event_name", "hookEventName", "hook_name", "hookName")
_HOOK_BUDGET_SCALES = (("guard_remaining_seconds", 1.0), ("guard_remaining_ms", 1000.0))
_CLI_TRANSPORT_FIELDS = (*_HOOK_EVENT_KEYS, *(key for key, _scale in _HOOK_BUDGET_SCALES))
_CLI_ADMISSION_LOOKUP_LIMIT_SECONDS = 10.0
_CLI_ENVIRONMENT_FEATURE = "native-hook-cli-environment-v1"
_CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES = 512 * 1024
# A full projection adds response keys to the lookup values sent in the request.
_CLI_ADMISSION_MAX_ENVIRONMENT_RESPONSE_BYTES = _CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES + 4 * 1024
_CLI_ENVIRONMENT_LOOKUP_SECONDS = 0.25
_CLI_INPUT_FEATURE = "native-hook-cli-input-v1"
_CLI_EVENT_FILE_FEATURE = "native-hook-cli-event-file-v1"
_CLI_STDIN_FEATURE = "native-hook-cli-stdin-v1"
_CLI_STDIN_ADMISSION_FEATURE = "native-hook-cli-stdin-admit-v1"
_CLI_STDIN_ENVIRONMENT_KEY = "HOL_GUARD_HOOK_STDIN_ENVIRONMENT"
_CLI_STDIN_ENVIRONMENT_MAX_BYTES = 12_000
_CLI_INPUT_MAX_BYTES = 6 * 1024 * 1024
_CLI_INPUT_WIRE_LIMIT = 2 * _CLI_INPUT_MAX_BYTES + _CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES


class CliAdmission(NamedTuple):
    event: str | None
    deadline: float
    environment: dict[str, object] | None
    workspace: Path | None = None


@dataclass(frozen=True, slots=True)
class NativeCliStdinCapture:
    # An attempted read that did not return a complete capture has no text.
    text: str | None
    admitted: tuple[dict[str, object], CliAdmission, float] | None = None


@dataclass(frozen=True, slots=True)
class NativePayloadFacts:
    event_name: str
    command_only: bool
    command: str | None
    tool_name: str
    launch_target: str
    artifact_id: str | None = None


def native_hook_facts_payload(payload: Mapping[str, object], *, harness: str | None = None) -> dict[str, object]:
    """Build the bounded payload projection accepted by the Rust facts owner."""

    event_payload = {
        key: payload[key]
        for key in (
            *_HOOK_EVENT_KEYS,
            "tool_input",
            "toolInput",
            "arguments",
            "tool_name",
            "toolName",
            "tool",
            "command",
            "cmd",
            "shell_command",
            "shellCommand",
        )
        if key in payload
    }
    if isinstance(harness, str) and harness:
        event_payload["_guard_hook_harness"] = harness
    return event_payload


def native_hook_facts(
    payload: Mapping[str, object],
    guard_home: Path,
    *,
    deadline: float | None = None,
    harness: str | None = None,
) -> NativePayloadFacts | None:
    """Return resident-normalized payload facts, or ``None`` on native absence."""

    event_payload = native_hook_facts_payload(payload, harness=harness)
    wire: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": f"hook-payload-facts-{uuid.uuid4().hex}",
        "payload": event_payload,
    }
    try:
        status = native_runtime_status(deadline_monotonic=deadline)
        timeout_seconds = 1.0 if deadline is None else min(1.0, deadline - time.monotonic())
        if timeout_seconds <= 0:
            return None
        response = _resident_request(
            operation="hook_payload_facts",
            request=wire,
            guard_home=guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=_FEATURE,
            response_schema=_RESULT_SCHEMA,
            max_request_bytes=_PAYLOAD_FACTS_MAX_REQUEST_BYTES,
            record_success=False,
            status=status,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    if response is None:
        return None
    result = response.get("result") if isinstance(response, Mapping) else None
    if not isinstance(result, Mapping):
        if status.identity is not None:
            native_record_resident_failure(
                status.identity.sha256, guard_home, reason="native_hook_payload_facts_result"
            )
        return None
    event = result.get("event_name")
    command_only = result.get("command_only")
    command = result.get("command")
    tool_name = result.get("tool_name")
    launch_target = result.get("launch_target")
    artifact_id = result.get("artifact_id")
    if (
        not isinstance(event, str)
        or not event
        or not isinstance(command_only, bool)
        or (command is not None and not isinstance(command, str))
        or not isinstance(tool_name, str)
        or not tool_name
        or not isinstance(launch_target, str)
        or not launch_target
        or (artifact_id is not None and not isinstance(artifact_id, str))
    ):
        if status.identity is not None:
            native_record_resident_failure(
                status.identity.sha256, guard_home, reason="native_hook_payload_facts_result"
            )
        return None
    if status.identity is not None:
        native_record_resident_success(status.identity.sha256, guard_home)
    return NativePayloadFacts(event, command_only, command, tool_name, launch_target, artifact_id)


def _cli_admission_wire(payload: Mapping[str, object]) -> tuple[dict[str, object], float]:
    wire: dict[str, object] = {key: value for key in _HOOK_EVENT_KEYS if isinstance(value := payload.get(key), str)}
    transport_seconds = None
    for key, scale in _HOOK_BUDGET_SCALES:
        value = payload.get(key)
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or (isinstance(value, float) and not math.isfinite(value))
        ):
            continue
        wire[key] = value
        # Bound the lookup by the caller's raw time. Rust sets the review budget.
        if transport_seconds is None and value >= 0:
            transport_seconds = min(scale * _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS, value) / scale
    if transport_seconds is None:
        transport_seconds = _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS
    return wire, transport_seconds


def native_cli_hook_admission(
    payload: Mapping[str, object],
    *,
    started_at: float,
    capture_environment: bool = False,
    deadline: float | None = None,
) -> CliAdmission:
    """Read CLI admission facts before a resident is necessarily available."""
    from .hook_execution_environment import cli_hook_environment_inputs

    wire, transport_seconds = _cli_admission_wire(payload)
    if isinstance(cwd := payload.get("cwd"), str):
        wire["cwd"] = cwd
    environment_identity: dict[str, object] = {}

    def with_environment(features: tuple[str, ...]) -> Mapping[str, object] | str:
        if _CLI_ENVIRONMENT_FEATURE not in features:
            return wire
        capture = cli_hook_environment_inputs()
        if capture is None:
            return wire
        environment_inputs, identity = capture
        # The JSON encoder escapes non-ASCII characters by default, so the
        # character count here is also the UTF-8 wire byte count.
        encoded = json.dumps({**wire, "execution_environment_inputs": environment_inputs}, sort_keys=True)
        if len(encoded) > _CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES:
            return wire
        environment_identity.update(identity)
        return encoded

    request: Mapping[str, object] | RequestWithFeatures = (
        RequestWithFeatures(with_environment) if capture_environment and transport_seconds > 0 else wire
    )
    lookup_deadline = started_at + transport_seconds
    if deadline is not None:
        lookup_deadline = min(lookup_deadline, deadline)
    facts = runtime_answer(
        "native-hook-cli-admission-v1",
        "hook-cli-admission",
        request,
        output_limit=(_CLI_ADMISSION_MAX_ENVIRONMENT_RESPONSE_BYTES if capture_environment else 64 * 1024),
        deadline=lookup_deadline,
    )
    return _cli_admission_answer(facts, started_at, environment_identity, payload)


def current_hook_execution_environment(*, deadline: float) -> dict[str, object]:
    """Project the local caller's stamp within an existing review deadline."""

    from .hook_execution_environment import unverified_environment

    started = time.monotonic()
    if started < deadline:
        admission = native_cli_hook_admission(
            {},
            started_at=started,
            capture_environment=True,
            deadline=min(deadline, started + _CLI_ENVIRONMENT_LOOKUP_SECONDS),
        )
        if admission.environment is not None:
            return admission.environment
    return unverified_environment()


def _embedded_stdin_bytes() -> bytes:
    """Copy an embedded stream to the native reader without decoding its frame."""
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    body = bytearray()
    while len(body) <= _CLI_INPUT_MAX_BYTES:
        chunk = stream.read(min(65536, _CLI_INPUT_MAX_BYTES + 1 - len(body)))
        if chunk is None:
            raise OSError("Incomplete input stream")
        if not chunk:
            return bytes(body)
        body.extend(chunk.encode("utf-8") if isinstance(chunk, str) else chunk)
    raise ValueError("Input exceeds the native transport limit")


def native_cli_hook_stdin(*, started_at: float) -> NativeCliStdinCapture | None:
    """Hand stdin to Rust, copying only streams the child cannot inherit."""
    embedded = sys.stdin is not sys.__stdin__
    try:
        if not embedded and (sys.stdin.fileno() != 0 or sys.stdin.isatty()):
            return None
    except (AttributeError, OSError, ValueError):
        return None

    from .native_runtime import _isolated_environment

    deadline = started_at + _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS
    try:
        status = native_runtime_status(deadline_monotonic=deadline)
    except (OSError, RuntimeError, ValueError):
        return None
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or _CLI_STDIN_FEATURE not in status.capabilities.features
    ):
        return None

    native = status.identity.path
    command = "hook-cli-stdin"
    environment = _isolated_environment()
    identity: dict[str, object] = {}
    if _CLI_STDIN_ADMISSION_FEATURE in status.capabilities.features:
        from .hook_execution_environment import cli_hook_environment_inputs

        capture = cli_hook_environment_inputs()
        inputs, identity = capture if capture is not None else (None, {})
        encoded = json.dumps(inputs, ensure_ascii=True, separators=(",", ":"))
        if len(encoded) <= _CLI_STDIN_ENVIRONMENT_MAX_BYTES:
            command = "hook-cli-stdin-admit"
            environment[_CLI_STDIN_ENVIRONMENT_KEY] = encoded

    try:
        frame = _embedded_stdin_bytes() if embedded else None
    except (AttributeError, OSError, ValueError):
        return NativeCliStdinCapture(None)
    launch_started = time.monotonic()
    remaining = min(deadline - launch_started, _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS)
    if remaining <= 0:
        return NativeCliStdinCapture(None)
    try:
        # The regular launcher uses stdin for its control request. This
        # bridge needs the caller's stdin and has no subprocesses of its own.
        completed = subprocess.run(
            [str(native), command, "--stdin", str(math.ceil(remaining * 1000))],
            cwd=native.parent,
            env=environment,
            stdin=None,
            input=frame,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=remaining,
            check=False,
        )
        # Native replies carry one newline after the bounded UTF-8 body.
        stdout = completed.stdout
        received_at = time.monotonic()
        if received_at >= deadline or completed.returncode != 0 or not stdout.endswith(b"\n"):
            return NativeCliStdinCapture(None)
        if command == "hook-cli-stdin-admit":
            return _admitted_stdin(stdout, launch_started, received_at, identity)
        if len(stdout) > _CLI_INPUT_MAX_BYTES + 1:
            return NativeCliStdinCapture(None)
        return NativeCliStdinCapture(stdout[:-1].decode("utf-8"))
    except (OSError, subprocess.SubprocessError, ValueError):
        # The child may have consumed part of stdin. Never read it again.
        return NativeCliStdinCapture(None)


def _admitted_stdin(
    stdout: bytes, launched_at: float, received_at: float, identity: Mapping[str, object]
) -> NativeCliStdinCapture:
    if len(stdout) > _CLI_INPUT_WIRE_LIMIT:
        return NativeCliStdinCapture(None)
    result = cast("object", json.loads(stdout))
    if not isinstance(result, dict):
        return NativeCliStdinCapture(None)
    facts = cast("dict[str, object]", result)
    elapsed = facts.get("capture_elapsed_ms")
    payload = _cli_input_payload(facts)
    if payload is None or type(elapsed) is not int or not 0 <= elapsed <= _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS * 1_000:
        return NativeCliStdinCapture(None)
    # Use the earliest plausible capture time, including subprocess startup
    # and response transport in the review budget.
    started_at = min(received_at, launched_at + elapsed / 1_000)
    admission = _cli_admission_answer(facts, started_at, identity, payload)
    payload, admission = _bound_captured_cli_input(payload, admission, facts, started_at, received_at)
    return NativeCliStdinCapture(None, (payload, admission, started_at))


def native_cli_hook_input(
    *, raw_text: str | None = None, event_file: str | None = None, started_at: float
) -> tuple[dict[str, object], CliAdmission]:
    """Decode and admit a captured body or a file within the caller's lookup budget."""
    from .hook_execution_environment import cli_hook_environment_inputs

    transport_seconds = _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS
    transport_fields: dict[str, object] = {}
    # Keep enough transport metadata to render a lifecycle response even when
    # capability lookup consumes the deadline. JSON can escape field names.
    if raw_text is not None and (any(f'"{key}"' in raw_text for key in _CLI_TRANSPORT_FIELDS) or r"\u" in raw_text):
        try:
            candidate = cast("object", json.loads(raw_text))
        except (ValueError, RecursionError):
            return _expired_cli_input({}, started_at)
        if isinstance(candidate, dict):
            transport_fields, transport_seconds = _cli_admission_wire(cast("dict[str, object]", candidate))
    identity: dict[str, object] = {}

    def request() -> Mapping[str, object] | str | None:
        wire: dict[str, object]
        if event_file is not None:
            try:
                # The runtime subprocess starts in its bundle. Preserve Unix
                # symlink traversal by leaving relative path components intact.
                if os.name == "nt":
                    event_path = os.path.abspath(event_file)
                elif os.path.isabs(event_file):
                    event_path = event_file
                else:
                    event_path = os.path.join(os.getcwd(), event_file)
            except OSError:
                return None
            wire = {"event_file": event_path}
        else:
            wire = {"payload_json": raw_text}
        capture = cli_hook_environment_inputs()
        if capture is not None:
            inputs, captured = capture
            if len(json.dumps(inputs)) <= _CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES:
                wire["execution_environment_inputs"] = inputs
                identity.update(captured)
        encoded = json.dumps(wire, ensure_ascii=False, separators=(",", ":"))
        try:
            return encoded if len(encoded.encode("utf-8")) <= _CLI_INPUT_WIRE_LIMIT else None
        except UnicodeEncodeError:
            return None

    deadline = started_at + transport_seconds
    # A file's hint is unknown until Rust opens it. Charge cold startup to
    # the original budget when the native response supplies the hint.
    facts = runtime_answer(
        _CLI_EVENT_FILE_FEATURE if event_file is not None else _CLI_INPUT_FEATURE,
        "hook-cli-input",
        request,
        output_limit=_CLI_INPUT_WIRE_LIMIT,
        deadline=deadline,
    )
    if facts is None:
        return _expired_cli_input(transport_fields, min(time.monotonic(), deadline))
    decoded = None if "input_error" in facts else _cli_input_payload(facts)
    if decoded is None:
        return _expired_cli_input(transport_fields, started_at)
    admission = _cli_admission_answer(facts, started_at, identity, decoded)
    if event_file is not None:
        return _bound_captured_cli_input(decoded, admission, facts, started_at, time.monotonic())
    return decoded, admission


def _bound_captured_cli_input(
    payload: dict[str, object],
    admission: CliAdmission,
    facts: Mapping[str, object],
    started_at: float,
    received_at: float,
) -> tuple[dict[str, object], CliAdmission]:
    if "transport_seconds" in facts:
        limit = facts["transport_seconds"]
        if (
            isinstance(limit, bool)
            or not isinstance(limit, (int, float))
            or not 0 <= limit <= _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS
        ):
            return _expired_cli_input(payload, started_at)
    else:
        # Older runtimes sent only the review budget, which has a minimum.
        _, limit = _cli_admission_wire(payload)
    deadline = started_at + limit
    if received_at >= deadline:
        return _expired_cli_input(payload, deadline)
    return payload, admission._replace(deadline=min(admission.deadline, deadline))


def _cli_input_payload(facts: Mapping[str, object]) -> dict[str, object] | None:
    payload = facts.get("payload")
    if payload is None and isinstance(raw_payload := facts.get("payload_json"), str):
        try:
            payload = cast("object", json.loads(raw_payload))
        except ValueError:
            return None
    return cast("dict[str, object]", payload) if isinstance(payload, dict) else None


def _expired_cli_input(fields: Mapping[str, object], deadline: float) -> tuple[dict[str, object], CliAdmission]:
    outage_fields = {key: fields[key] for key in _HOOK_EVENT_KEYS if isinstance(fields.get(key), str)}
    if outage_fields:
        return outage_fields, CliAdmission(None, deadline, None)
    return {}, CliAdmission("PreToolUse", deadline, None)


def _cli_admission_answer(
    facts: Mapping[str, object] | None,
    started_at: float,
    environment_identity: Mapping[str, object],
    payload: Mapping[str, object],
) -> CliAdmission:
    if facts is None:
        return CliAdmission(None, started_at, None)
    event, budget = facts.get("event_name"), facts.get("budget_seconds")
    if (
        isinstance(event, str)
        and isinstance(budget, (int, float))
        and not isinstance(budget, bool)
        and 0 < budget <= 10
    ):
        projected = facts.get("execution_environment")
        environment = None
        if environment_identity and isinstance(projected, dict):
            environment = {**cast("dict[str, object]", projected), **environment_identity}
        cwd = payload.get("cwd")
        if "use_payload_cwd" in facts:
            selected = facts["use_payload_cwd"]
            if type(selected) is not bool or (selected and not isinstance(cwd, str)):
                return CliAdmission(None, started_at, None)
        else:
            # Admission replies predating the native workspace selector.
            selected = isinstance(cwd, str) and Path(cwd).is_absolute()
        workspace = Path(cwd) if selected and isinstance(cwd, str) else None
        return CliAdmission(event, started_at + budget, environment, workspace)
    return CliAdmission(None, started_at, None)


__all__ = [
    "NativeCliStdinCapture",
    "NativePayloadFacts",
    "current_hook_execution_environment",
    "native_cli_hook_admission",
    "native_cli_hook_stdin",
    "native_hook_facts",
    "native_hook_facts_payload",
]
