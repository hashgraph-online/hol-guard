"""Resident transport and DTO adapters for native package operations.

Package evaluation is terminal in ``native_supply_chain_eval``. The older
intent/authority adapters still expose optional transport results; their
production caller cutover remains tracked under RTM-028.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .models import GuardArtifact
from .native_context import _canonical_request_sha256, _resolve_digest_home, ensure_resident_prerequisite
from .native_package_authority_wire import (
    _EVALUATION_VIEW_WIRE_FIELDS as _EVALUATION_VIEW_WIRE_FIELDS,
)
from .native_package_authority_wire import (
    NativePackageArtifactUnavailableError as NativePackageArtifactUnavailableError,
)
from .native_package_authority_wire import (
    NativePackageEvaluationViewUnavailableError as NativePackageEvaluationViewUnavailableError,
)
from .native_package_authority_wire import (
    NativePackageIntentUnavailableError as NativePackageIntentUnavailableError,
)
from .native_package_authority_wire import (
    _artifact_from_wire as _artifact_from_wire,
)
from .native_package_authority_wire import (
    _bound_intent_from_response,
    _intent_from_response,
)
from .native_package_authority_wire import (
    _evaluation_from_view as _evaluation_from_view,
)
from .native_resident_client import native_resident_client_request
from .native_runtime import _isolated_environment, native_runtime_status
from .native_runtime_resilience import (
    native_record_resident_failure,
    native_record_resident_success,
)

if TYPE_CHECKING:
    from .runtime.package_intent_common import PackageIntent

_MAX_REQUEST_BYTES = 256 * 1024
# A workspace audit sends one intent holding every scanned lockfile target, so
# the artifact request takes the same budget as the evaluation it feeds.
_ARTIFACT_MAX_REQUEST_BYTES = 4 * 1024 * 1024
_RESIDENT_PROTOCOL_FEATURE = "resident-protocol-v2"
_PACKAGE_AUTHORITY_FEATURE = "package-authority-v1"
_PACKAGE_INTENT_EXTRACT_FEATURE = "package-intent-extract-v1"
# Mirrors PACKAGE_INTENT_EXTRACT_MAX_BYTES: the tool arguments ride in the
# request whole, so the bound matches the MCP tool-call identity request that
# carries the same arguments.
_EXTRACT_MAX_REQUEST_BYTES = 6 * 1024 * 1024 - 64 * 1024
# Room the operation envelope adds around the request on the wire.
_EXTRACT_ENVELOPE_RESERVE_BYTES = 1024
# The resident reads commands five levels into the arguments and its decoder
# refuses deeper nesting than 128, so anything past this depth is sent as null
# rather than failing the whole request.
_EXTRACT_MAX_DEPTH = 16
_PACKAGE_EVALUATION_VIEW_FEATURE = "package-evaluation-view-v1"
# Mirrors PACKAGE_EVALUATION_VIEW_MAX_REQUEST_BYTES: the view reads back rows the
# resident answered inside one reply, so its request takes the reply budget.
_EVALUATION_VIEW_MAX_REQUEST_BYTES = 2 * 1024 * 1024
_REQUEST_SCHEMA = "guard-package-authority-request.v1"
_RESULT_SCHEMA = "guard-package-authority-result.v1"
_request_counter = 0


def _request_id() -> str:
    global _request_counter
    _request_counter += 1
    return f"package-authority-{_request_counter}-{time.monotonic_ns()}"


def _unique_response_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate native response field")
        result[key] = value
    return result


def _resident_request(
    *,
    operation: str,
    request: dict[str, object],
    guard_home: Path,
    timeout_seconds: float,
    deadline_monotonic: float | None = None,
    required_features: tuple[str, ...] = (_PACKAGE_AUTHORITY_FEATURE,),
    max_request_bytes: int = _MAX_REQUEST_BYTES,
    result_schema: str = _RESULT_SCHEMA,
    validate_reply: Callable[[dict[str, object]], None] | None = None,
) -> dict[str, object] | None:
    """Transport shared by package-authority operations; callers own failure handling.

    ``result_schema`` is the reply discriminator this operation answers under.
    Operations outside the package-authority family carry their own, and a
    transport that only ever accepted this module's would discard every one of
    their successful replies as malformed.
    """
    if deadline_monotonic is not None:
        now = time.monotonic()
        deadline_monotonic = min(deadline_monotonic, now + timeout_seconds)
        if deadline_monotonic <= now:
            return None
    status = (
        native_runtime_status()
        if deadline_monotonic is None
        else native_runtime_status(deadline_monotonic=deadline_monotonic)
    )
    if not status.available or not status.compatible or status.identity is None or status.capabilities is None:
        return None
    features = set(status.capabilities.features)
    if _RESIDENT_PROTOCOL_FEATURE not in features or any(item not in features for item in required_features):
        return None
    remaining_seconds = timeout_seconds if deadline_monotonic is None else deadline_monotonic - time.monotonic()
    if remaining_seconds <= 0:
        return None

    envelope = {
        "operation": operation,
        "request": request,
        "deadline_budget_ms": max(1, int(remaining_seconds * 1000)),
    }
    try:
        payload = json.dumps(envelope).encode("utf-8")
    except (TypeError, ValueError):
        return None
    if len(payload) > max_request_bytes:
        return None
    environment = _isolated_environment()
    response = native_resident_client_request(
        executable=status.identity.path,
        guard_home=guard_home,
        environment=environment,
        payload=payload,
        timeout_seconds=remaining_seconds,
        deadline_monotonic=deadline_monotonic,
    )
    if response is None:
        native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_transport")
        return None
    try:
        decoded = json.loads(response.decode("utf-8"), object_pairs_hook=_unique_response_object)
    except (UnicodeDecodeError, ValueError):
        native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_malformed")
        return None
    if not isinstance(decoded, dict):
        if validate_reply is not None:
            native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_malformed")
        return None
    if decoded.get("schema") != result_schema:
        native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_schema")
        return None
    if decoded.get("status") != "ok":
        if validate_reply is not None and decoded.get("status") != "error":
            native_record_resident_failure(status.identity.sha256, guard_home, reason=f"native_{operation}_malformed")
        # No successful native result. Terminal callers must not reinterpret
        # this as permission to reuse a cached Python decision.
        return None
    if validate_reply is not None:
        try:
            validate_reply(decoded)
        except NativePackageIntentUnavailableError as error:
            native_record_resident_failure(status.identity.sha256, guard_home, reason=str(error))
            raise
    native_record_resident_success(status.identity.sha256, guard_home)
    return decoded


def _resident_environment(environment: Mapping[str, str] | None) -> dict[str, str] | None:
    """The environment the resident must resolve the launch in.

    The resident is long-lived, so its own ``PATH`` and home are the ones it
    was spawned with.  A caller that passes no environment still means the
    ambient one this decision is being made in — the Python baseline resolves
    the manager from ``os.environ`` — and a manager the resident cannot
    reproduce (`npx` absent from a spawn-time ``PATH``) makes the launch
    evidence incomplete and sends a contained TypeScript typecheck back to
    review.  Bind the caller's ``PATH`` whenever it is not already part of the
    request, and bind ``HOME`` when the caller passed no environment so npm
    reads that caller's user config.
    """

    ambient_path = os.environ.get("PATH")
    if environment is None:
        # npm reads the user config from the caller's home. The resident
        # process can have a different home, so that home travels with PATH.
        ambient: dict[str, str] = {}
        if ambient_path:
            ambient["PATH"] = ambient_path
        home = os.environ.get("HOME")
        if home:
            ambient["HOME"] = home
        return ambient or None
    if "PATH" in environment or not ambient_path:
        return dict(environment)
    return {**environment, "PATH": ambient_path}


def package_intent_parse_native(
    command_text: str,
    *,
    workspace: Path | None = None,
    home_dir: Path | None = None,
    canonical_command: Mapping[str, object] | None = None,
    environment: Mapping[str, str] | None = None,
    guard_home: Path,
    timeout_seconds: float = 5.0,
    deadline_monotonic: float | None = None,
    require_answer: bool = False,
) -> PackageIntent | None:
    """Hydrate exact intent targets and argv from the bound private channel.

    ``None`` is the resident's "no package intent" answer. With
    ``require_answer``, a missing or malformed answer raises instead of reading
    as no intent, so a caller can fail closed.
    """
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": _request_id(),
        "command_text": command_text,
        "workspace": str(workspace) if workspace is not None else None,
        "home_dir": str(home_dir) if home_dir is not None else None,
        "canonical_command": dict(canonical_command) if canonical_command else None,
        "environment": _resident_environment(environment),
    }
    intent: PackageIntent | None = None

    def validate_reply(reply: dict[str, object]) -> None:
        nonlocal intent
        intent = _bound_intent_from_response(reply, request)

    response = _resident_request(
        operation="package_intent_parse",
        request=request,
        guard_home=guard_home,
        timeout_seconds=timeout_seconds,
        deadline_monotonic=deadline_monotonic,
        validate_reply=validate_reply if require_answer else None,
    )
    if require_answer and response is not None:
        return intent
    return _intent_from_response(response, require_answer=require_answer)


def package_intent_extract_native(
    tool_name: object,
    arguments: object,
    *,
    action_envelope_command: str | None,
    workspace: Path | None = None,
    home_dir: Path | None = None,
    environment: Mapping[str, str] | None = None,
    guard_home: Path,
    timeout_seconds: float = 5.0,
) -> PackageIntent | None:
    """The first package intent a tool call's commands name, or ``None``.

    The resident walks a shell tool's arguments for command texts, parses each
    until one names a package intent, and otherwise parses the action
    envelope's command, all in one request.
    """

    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": _request_id(),
        "tool_name": tool_name if isinstance(tool_name, str) and _transportable(tool_name) else None,
        "arguments": _command_tree(arguments, depth=0),
        "action_envelope_command": (
            action_envelope_command if action_envelope_command and _transportable(action_envelope_command) else None
        ),
        "workspace": str(workspace) if workspace is not None else None,
        "home_dir": str(home_dir) if home_dir is not None else None,
        "environment": _resident_environment(environment),
    }
    deadline = time.monotonic() + timeout_seconds
    if _fits(request):
        return _extract_once(request, guard_home=guard_home, deadline=deadline)
    # The arguments and the envelope command do not fit together. The resident
    # walks the arguments before it reads the envelope command, so asking for
    # each in turn gives the answer one request would have.
    walked = {**request, "action_envelope_command": None}
    if _fits(walked):
        intent = _extract_once(walked, guard_home=guard_home, deadline=deadline)
        if intent is not None:
            return intent
    if request["action_envelope_command"] is None:
        return None
    return _extract_once(
        {**request, "request_id": _request_id(), "arguments": None}, guard_home=guard_home, deadline=deadline
    )


def _fits(request: dict[str, object]) -> bool:
    return _encoded_size(request) <= _EXTRACT_MAX_REQUEST_BYTES - _EXTRACT_ENVELOPE_RESERVE_BYTES


def _extract_once(request: dict[str, object], *, guard_home: Path, deadline: float) -> PackageIntent | None:
    response = _resident_request(
        operation="package_intent_extract",
        request=request,
        guard_home=guard_home,
        timeout_seconds=max(0.0, deadline - time.monotonic()),
        deadline_monotonic=deadline,
        required_features=(_PACKAGE_AUTHORITY_FEATURE, _PACKAGE_INTENT_EXTRACT_FEATURE),
        max_request_bytes=_EXTRACT_MAX_REQUEST_BYTES,
    )
    return _intent_from_response(response, require_answer=False)


def _command_tree(value: object, *, depth: int) -> object:
    """Project tool arguments onto the values the resident reads commands from.

    Only strings, lists and objects can hold a command, so every other value is
    sent as null: it never spends request budget, and a value JSON cannot carry
    (a NaN, a lone surrogate) never fails the whole request.
    """

    if depth > _EXTRACT_MAX_DEPTH:
        return None
    if isinstance(value, str):
        return value if _transportable(value) else None
    if isinstance(value, list):
        return [_command_tree(item, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        tree: dict[str, object] = {}
        renamed: list[tuple[str, object]] = []
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            if _transportable(key):
                tree[key] = _command_tree(item, depth=depth + 1)
            else:
                # A key JSON cannot carry never names a command, but the
                # value under it is still walked; repr() escapes it and its
                # quotes keep it from colliding with a key the resident reads.
                renamed.append((repr(key), item))
        for key, item in renamed:
            if key not in tree:
                tree[key] = _command_tree(item, depth=depth + 1)
        return tree
    return None


def _encoded_size(value: object) -> int:
    """The ASCII-escaped wire length of ``value``; past any bound when unencodable."""

    try:
        return len(json.dumps(value))
    except (TypeError, ValueError):
        return _EXTRACT_MAX_REQUEST_BYTES + 1


def _transportable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def package_request_artifact_native(
    intent: PackageIntent,
    *,
    harness: str,
    config_path: str,
    source_scope: str,
    guard_home: Path | None = None,
    timeout_seconds: float = 5.0,
    deadline_monotonic: float | None = None,
) -> GuardArtifact:
    """Ask the resident to name the review ``intent`` earns.

    The request carries the intent exactly as the caller holds it — ``asdict``,
    not the sanitized ``to_dict`` the public metadata carries. The artifact's
    fingerprint hashes the exact ``raw_spec``, ``source_url`` and argv, so an
    intent sent in its redacted spelling would key the review under an id no
    earlier approval was stored under. Those exact values already cross this
    channel in the other direction, as the private metadata of a parsed intent.

    Every outcome other than a well-formed, request-bound ``ok`` reply raises:
    the artifact id is the key a saved approval is matched under, and deriving
    it here instead would put a second implementation in charge of which
    review an approval stands for.
    """

    home = _resolve_digest_home(guard_home)
    if not ensure_resident_prerequisite(home):
        raise NativePackageArtifactUnavailableError("native_package_artifact_unavailable")
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": _request_id(),
        "intent": asdict(intent),
        "harness": harness,
        "config_path": config_path,
        "source_scope": source_scope,
    }
    try:
        request_sha256 = "sha256:" + _canonical_request_sha256(request)
    except (TypeError, ValueError) as error:
        raise NativePackageArtifactUnavailableError("native_package_artifact_unavailable") from error
    response = _resident_request(
        operation="package_request_artifact",
        request=request,
        guard_home=home,
        timeout_seconds=timeout_seconds,
        deadline_monotonic=deadline_monotonic,
        max_request_bytes=_ARTIFACT_MAX_REQUEST_BYTES,
    )
    if response is None:
        raise NativePackageArtifactUnavailableError("native_package_artifact_unavailable")
    if response.get("request_id") != request["request_id"] or response.get("request_sha256") != request_sha256:
        # Another request's artifact id would file this review under an approval
        # it never earned.
        identity = native_runtime_status().identity
        if identity is not None:
            native_record_resident_failure(identity.sha256, home, reason="native_package_request_artifact_unbound")
        raise NativePackageArtifactUnavailableError("native_package_artifact_unbound")
    return _artifact_from_wire(response.get("payload"))


def evaluation_from_native_payload(
    payload: Mapping[str, object],
    *,
    guard_home: Path | None = None,
    timeout_seconds: float = 5.0,
) -> Any:
    """Read a stored or replayed package evaluation back into its typed shape.

    The payload a caller holds is whatever was written at evaluation time, so
    turning it into the view a harness shows means knowing every default, which
    policy actions are recognised, what an unrecognised one costs, and how the
    user copy reads once the local route has no cloud inbox to send anyone to.
    That grammar is the resident's. The caller sends the payload and the four
    identity fields the stored row does not carry, and reads the answer.

    Every outcome other than a well-formed, request-bound ``ok`` reply raises.
    A view composed here instead would be a second reading of a verdict the
    resident already decided.
    """

    data = dict(payload)
    bundle_version = data.get("bundle_version")
    raw_workspace_fingerprint = data.get("workspace_fingerprint")
    home = _resolve_digest_home(guard_home)
    if not ensure_resident_prerequisite(home):
        raise NativePackageEvaluationViewUnavailableError("native_package_evaluation_view_unavailable")
    request: dict[str, object] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": _request_id(),
        "payload": data,
        "package_intent_hash": str(data.get("package_intent_hash") or ""),
        "policy_version": str(data.get("policy_version") or ""),
        # Absent identity travels as an explicit null. The reply is bound by the
        # canonical digest of this request, and a key one side omits and the
        # other fills in would unbind every request without a bundle version.
        "bundle_version": bundle_version if isinstance(bundle_version, str) else None,
        "workspace_fingerprint": (raw_workspace_fingerprint if isinstance(raw_workspace_fingerprint, str) else None),
    }
    try:
        request_sha256 = "sha256:" + _canonical_request_sha256(request)
    except (TypeError, ValueError) as error:
        raise NativePackageEvaluationViewUnavailableError("native_package_evaluation_view_unavailable") from error
    response = _resident_request(
        operation="package_evaluation_view",
        request=request,
        guard_home=home,
        timeout_seconds=timeout_seconds,
        required_features=(_PACKAGE_EVALUATION_VIEW_FEATURE,),
        max_request_bytes=_EVALUATION_VIEW_MAX_REQUEST_BYTES,
    )
    if response is None or response.get("code") != "ok":
        # A reply whose code is not ``ok`` did not answer with a view, whatever
        # its status and payload look like.
        raise NativePackageEvaluationViewUnavailableError("native_package_evaluation_view_unavailable")
    if response.get("request_id") != request["request_id"] or response.get("request_sha256") != request_sha256:
        # Another request's view would describe a package this caller never
        # evaluated.
        identity = native_runtime_status().identity
        if identity is not None:
            native_record_resident_failure(identity.sha256, home, reason="native_package_evaluation_view_unbound")
        raise NativePackageEvaluationViewUnavailableError("native_package_evaluation_view_unbound")
    return _evaluation_from_view(response.get("payload"))
