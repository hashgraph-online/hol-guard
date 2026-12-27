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
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple, TypedDict, cast

from .mdm.runtime_request import RequestWithFeatures, runtime_answer
from .native_hook_availability import offline_availability
from .native_runtime import native_runtime_status
from .runtime.harness_attribution import CLI_ATTRIBUTION_FEATURE, CLI_STDIN_ATTRIBUTION_KEY, cli_hook_attribution

_INPUT = offline_availability()["cli_input"]
_ENV = _INPUT["environment"]
HOOK_EXECUTION_ENVIRONMENT_KEY: str = _ENV["key"]
LIBRARY_SEARCH_PATH_NAMES: tuple[str, ...] = tuple(_ENV["libraries"])
_FACTS = offline_availability()["payload_facts"]
HOOK_EVENT_KEYS = tuple(offline_availability()["event_fields"])
_PAYLOAD_FIELDS = (*HOOK_EVENT_KEYS, *_FACTS["fields"])
_HOOK_BUDGET_SCALES = _FACTS["hints"]
_CLI_TRANSPORT_FIELDS = (*HOOK_EVENT_KEYS, *(key for key, _scale in _HOOK_BUDGET_SCALES))
_CLI_ADMISSION_LOOKUP_LIMIT_SECONDS = float(_FACTS["max_seconds"])
_CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES = _INPUT["environment_request"]
# A full projection adds response keys to the lookup values sent in the request.
_CLI_ADMISSION_MAX_ENVIRONMENT_RESPONSE_BYTES = _CLI_ADMISSION_MAX_ENVIRONMENT_REQUEST_BYTES + 4 * 1024
_CLI_STDIN_ENVIRONMENT_MAX_BYTES = _INPUT["max_environment"]
_CLI_INPUT_MAX_BYTES = _INPUT["max_payload"]
_CLI_INPUT_WIRE_LIMIT = _INPUT["max_request"]


class ReviewPayloadFacts(TypedDict):
    is_command: bool
    tool_name: str
    launch_target: str
    artifact_id: str
    connector_candidate: bool
    receipt_only: bool
    package_review_reason: str | None


def project_fact_inputs(payload: Mapping[str, object], *, harness: str | None = None) -> dict[str, object]:
    wire = {key: payload[key] for key in _PAYLOAD_FIELDS if key in payload}
    if isinstance(harness, str) and harness:
        wire[_FACTS["harness"]] = harness
    return wire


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


def _local_commitment(environment: Mapping[str, str]) -> dict[str, object]:
    from .native_context import _canonical_request_sha256

    active = {k: v for k, v in environment.items() if v and k not in _ENV["omit"]}
    names = sorted(active.keys() | (environment.keys() & set(_ENV["retain_empty"])))
    return {"environment_names": names, "environment_digest": _canonical_request_sha256(active)}


def cli_hook_environment_inputs() -> tuple[dict[str, str], dict[str, object]] | None:
    """Keep the commitment local and transmit only the native lookup fields."""
    environment = os.environ.copy()
    inputs = {k: environment[k] for k in _ENV["values"] if k in environment}
    inputs.update({k: "" for k in _ENV["presence"] if k in environment})
    try:
        for value in inputs.values():
            value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return inputs, _local_commitment(environment)


def unverified_environment() -> dict[str, object]:
    from copy import deepcopy

    environment = os.environ.copy()
    stamp = {**deepcopy(_ENV["fallback"]), **_local_commitment(environment)}
    for field, name, default, retain_empty in _ENV["bindings"]:
        value = environment.get(name, default)
        stamp[field] = value if value or retain_empty else default
    return stamp


def current_hook_execution_environment(*, deadline: float) -> dict[str, object]:
    started = time.monotonic()
    if started < deadline:
        admission = native_cli_hook_admission(
            {}, started_at=started, capture_environment=True, deadline=min(deadline, started + _ENV["lookup_ms"] / 1000)
        )
        if admission.environment is not None:
            return admission.environment
    return unverified_environment()


def collect_hook_execution_environment() -> dict[str, object]:
    environment = native_cli_hook_admission({}, started_at=time.monotonic(), capture_environment=True).environment
    return environment if environment is not None else unverified_environment()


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

    wire, transport_seconds = _cli_admission_wire(payload)
    if isinstance(cwd := payload.get("cwd"), str):
        # Only the absolute-path selector sees this copy. Preserve the original OS path locally.
        wire["cwd"] = cwd.encode("utf-8", "replace").decode("utf-8")
    environment_identity: dict[str, object] = {}

    def with_environment(features: tuple[str, ...]) -> Mapping[str, object] | str:
        if _INPUT["environment_feature"] not in features:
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
        _INPUT["admission_feature"],
        _INPUT["admission"],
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
            action = next((row["action"] for row in _INPUT["readers"] if row["requires"] in features), None)
            if action == "read":
                native = status.identity.path
                break
            if action != "upgrade":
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
    environment[_INPUT["stdin_environment"]] = "null" if oversized else encoded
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
            [str(native), _INPUT["stdin"], "--stdin", str(math.ceil(remaining * 1000))],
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
        _INPUT["event_file" if event_file is not None else "feature"],
        _INPUT["command"],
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
    return {}, CliAdmission(offline_availability()["default_event"], deadline, None)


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
        and 0 < budget <= _CLI_ADMISSION_LOOKUP_LIMIT_SECONDS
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
    "current_hook_execution_environment",
    "native_cli_hook_admission",
    "native_cli_hook_stdin",
    "project_fact_inputs",
]
