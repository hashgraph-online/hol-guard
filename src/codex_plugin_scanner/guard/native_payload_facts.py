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

from .hook_execution_environment import HOOK_EXECUTION_ENVIRONMENT_KEY, current_hook_execution_environment
from .mdm.runtime_request import RequestWithFeatures, runtime_answer
from .native_execution import _resident_request
from .native_review_payload_facts import HOOK_EVENT_KEYS, native_hook_facts_payload
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success
from .runtime.harness_attribution import CLI_ATTRIBUTION_FEATURE, CLI_STDIN_ATTRIBUTION_KEY, cli_hook_attribution

_FEATURE = "hook-payload-facts-v1"
_REQUEST_SCHEMA = "guard-hook-payload-facts-request.v1"
_RESULT_SCHEMA = "guard-hook-payload-facts-result.v1"
_PAYLOAD_FACTS_MAX_REQUEST_BYTES = 6 * 1024 * 1024
_HOOK_BUDGET_SCALES = (("guard_remaining_seconds", 1.0), ("guard_remaining_ms", 1000.0))
_CLI_TRANSPORT_FIELDS = (*HOOK_EVENT_KEYS, *(key for key, _scale in _HOOK_BUDGET_SCALES))
_CLI_ADMISSION_LOOKUP_LIMIT_SECONDS = 10.0
_CLI_ENVIRONMENT_FEATURE = "native-hook-cli-environment-v1"
_CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES = 512 * 1024
# A full projection adds response keys to the lookup values sent in the request.
_CLI_ADMISSION_MAX_ENVIRONMENT_RESPONSE_BYTES = _CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES + 4 * 1024
_CLI_INPUT_FEATURE = "native-hook-cli-input-v1"
_CLI_EVENT_FILE_FEATURE = "native-hook-cli-event-file-v1"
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
    resolved_harness: str | None = None


@dataclass(frozen=True, slots=True)
class NativeCliStdinCapture:
    payload: dict[str, object]
    admission: CliAdmission
    started_at: float


@dataclass(frozen=True, slots=True)
class NativePayloadFacts:
    event_name: str
    command_only: bool
    command: str | None
    tool_name: str
    launch_target: str
    artifact_id: str | None = None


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
    wire: dict[str, object] = {key: value for key in HOOK_EVENT_KEYS if isinstance(value := payload.get(key), str)}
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
        # Only the absolute-path selector sees this copy. Preserve the original OS path locally.
        wire["cwd"] = cwd.encode("utf-8", "replace").decode("utf-8")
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


def native_cli_hook_stdin(*, started_at: float, requested_harness: str | None = None) -> NativeCliStdinCapture | None:
    """Hand stdin to Rust, copying only streams the child cannot inherit."""
    embedded = sys.stdin is not sys.__stdin__
    try:
        if not embedded and (sys.stdin.fileno() != 0 or sys.stdin.isatty()):
            return None
    except (AttributeError, OSError, ValueError):
        return None

    from .hook_execution_environment import cli_hook_environment_inputs
    from .native_runtime import _isolated_environment, native_bundled_helper_status

    deadline = started_at + _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS
    try:
        # Select a reader before handing over the stream. A capture-only
        # executable would restart admission after the original deadline.
        for lookup in (native_runtime_status, native_bundled_helper_status):
            status = lookup(deadline_monotonic=deadline)
            if not status.available or not status.compatible or status.identity is None or status.capabilities is None:
                return None
            features = status.capabilities.features
            if _CLI_STDIN_ADMISSION_FEATURE in features:
                native = status.identity.path
                break
            if "native-hook-cli-stdin-v1" not in features:
                return None
        else:
            return None
    except (OSError, RuntimeError, ValueError):
        return None

    environment = _isolated_environment()
    capture = cli_hook_environment_inputs()
    inputs, identity = capture if capture is not None else (None, {})
    encoded = json.dumps(inputs, ensure_ascii=True, separators=(",", ":"))
    oversized = len(encoded) > _CLI_STDIN_ENVIRONMENT_MAX_BYTES
    environment[_CLI_STDIN_ENVIRONMENT_KEY] = "null" if oversized else encoded
    if requested_harness is not None and CLI_ATTRIBUTION_FEATURE in features:
        environment[CLI_STDIN_ATTRIBUTION_KEY] = json.dumps(cli_hook_attribution(requested_harness))

    try:
        frame = _embedded_stdin_bytes() if embedded else None
    except (AttributeError, OSError, ValueError):
        return None
    launch_started = time.monotonic()
    remaining = min(deadline - launch_started, _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS)
    if remaining <= 0:
        return None
    try:
        # The regular launcher uses stdin for its control request. This
        # bridge needs the caller's stdin and has no subprocesses of its own.
        completed = subprocess.run(
            [str(native), "hook-cli-stdin-admit", "--stdin", str(math.ceil(remaining * 1000))],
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
            return None
        result = _admitted_stdin(stdout, launch_started, received_at, {} if oversized else identity)
        if not oversized or result is None:
            return result
        # Only the environment exceeded the process environment limit. Never
        # resend the hook or extend its clock to project the caller's stamp.
        if HOOK_EXECUTION_ENVIRONMENT_KEY in result.payload or received_at >= result.admission.deadline:
            return result
        stamp = current_hook_execution_environment(deadline=result.admission.deadline)
        return NativeCliStdinCapture(result.payload, result.admission._replace(environment=stamp), result.started_at)
    except (OSError, subprocess.SubprocessError, ValueError):
        # The child may have consumed part of stdin. Never read it again.
        return None


def _admitted_stdin(
    stdout: bytes, launched_at: float, received_at: float, identity: Mapping[str, object]
) -> NativeCliStdinCapture | None:
    if len(stdout) > _CLI_INPUT_WIRE_LIMIT:
        return None
    result = cast("object", json.loads(stdout))
    if not isinstance(result, dict):
        return None
    facts = cast("dict[str, object]", result)
    elapsed = facts.get("capture_elapsed_ms")
    payload = _cli_input_payload(facts)
    if payload is None or type(elapsed) is not int or not 0 <= elapsed <= _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS * 1_000:
        return None
    # Use the earliest plausible capture time, including subprocess startup
    # and response transport in the review budget.
    started_at = min(received_at, launched_at + elapsed / 1_000)
    admission = _cli_admission_answer(facts, started_at, identity, payload)
    payload, admission = _bound_captured_cli_input(payload, admission, facts, started_at, received_at)
    return NativeCliStdinCapture(payload, admission, started_at)


def native_cli_hook_input(
    *,
    raw_text: str | None = None,
    event_file: str | None = None,
    started_at: float,
    requested_harness: str | None = None,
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

    def request(features: tuple[str, ...] = ()) -> Mapping[str, object] | str | None:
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
        if requested_harness is not None and CLI_ATTRIBUTION_FEATURE in features:
            wire["attribution"] = cli_hook_attribution(requested_harness)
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
        RequestWithFeatures(request) if requested_harness is not None else request,
        output_limit=_CLI_INPUT_WIRE_LIMIT,
        deadline=deadline,
    )
    if facts is None:
        return _expired_cli_input(transport_fields, min(time.monotonic(), deadline))
    decoded = None if "input_error" in facts else _cli_input_payload(facts)
    if decoded is None:
        payload, admission = _expired_cli_input(transport_fields, started_at)
        return payload, admission._replace(resolved_harness=_resolved_harness(facts))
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
        fields, expired = _expired_cli_input(payload, deadline)
        return fields, expired._replace(resolved_harness=admission.resolved_harness)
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
    outage_fields = {key: fields[key] for key in HOOK_EVENT_KEYS if isinstance(fields.get(key), str)}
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
        selected = facts.get("use_payload_cwd", True)
        workspace = Path(cwd) if selected and isinstance(cwd, str) else None
        if workspace is not None and not workspace.is_absolute():
            workspace = None
        if type(selected) is not bool or ("use_payload_cwd" in facts and selected and workspace is None):
            return CliAdmission(None, started_at, None)
        return CliAdmission(event, started_at + budget, environment, workspace, _resolved_harness(facts))
    return CliAdmission(None, started_at, None, resolved_harness=_resolved_harness(facts))


def _resolved_harness(facts: Mapping[str, object]) -> str | None:
    harness = facts.get("resolved_harness")
    return harness if isinstance(harness, str) and harness else None


__all__ = [
    "NativeCliStdinCapture",
    "NativePayloadFacts",
    "current_hook_execution_environment",
    "native_cli_hook_admission",
    "native_cli_hook_stdin",
    "native_hook_facts",
    "native_hook_facts_payload",
]
