"""Per-harness hook payload handling answered by the native runtime.

Python forwards the raw harness hook payload plus the host facts the resident
may not read (home, cwd, ``PATH``); the resident prepares the payload, builds the
typed action envelope, and derives command text views. Infrastructure failures
raise ``NativeHookAdapterError`` and rejected payloads raise ``ValueError``.

Payload values travel in an order-preserving tagged form (``["d", key, value,
...]`` objects, ``["l", item, ...]`` lists, raw scalars) because the envelope
depends on key order.

Size policy. The resident always sees the complete payload: nothing it parses
is ever replaced, shortened, or elided. A request that cannot fit the transport
cap fails closed with ``native_hook_adapter_request_too_large``; an answer that
cannot fit the response cap fails closed with the resident's
``native_hook_adapter_response_too_large``. The one exception is a pure
pass-through blob: when an ``action_envelope`` request is over the cap, root
output blobs the envelope redacts wholesale are replaced by the string the
resident would have produced for them. Oversize strings the resident echoes
byte-for-byte come back as ``["r", sha256]`` references into the request, so
large payloads round-trip without raising either cap.
"""

from __future__ import annotations

import copy
import json
import math
import os
import re
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

from .native_context import (
    _canonical_request_sha256,
    _resolve_digest_home,
    bind_context_digest_home,
    ensure_resident_prerequisite,
    reset_context_digest_home,
)
from .native_execution import _resident_request
from .native_hook_availability import offline_availability
from .native_resident_client import (
    native_resident_client_failure_code,
    native_resident_client_failure_hold_key,
    record_native_resident_client_failure_code,
    record_native_resident_client_failure_hold_key,
)
from .native_resident_decision import OrderedJson, OrderedValueTooLargeError
from .native_resident_revival import RESTART_BLOCKED_CODE, restart_hold_seconds_remaining

if TYPE_CHECKING:
    from .native_runtime_values import NativeRuntimeStatus

_TRANSPORT = offline_availability()["adapter_transport"]
HOOK_ADAPTER_FEATURE: str = _TRANSPORT["feature"]
_WIRE = _TRANSPORT["wire"]
_RESULT_SCHEMA = _TRANSPORT["result"]
_RESIDENT_CODE = re.compile(r"^native_hook_adapter_[a-z_]{1,64}$")
_UNAVAILABLE = "native_hook_adapter_unavailable"
_INVALID = "native_hook_adapter_payload_invalid"
_DEADLINE = "native_hook_adapter_deadline_expired"
_REQUEST_TOO_LARGE = "native_hook_adapter_request_too_large"
_TIMEOUT_SECONDS = 5.0
_RETRY_MIN_SECONDS = 1.0
_CLIENT_TIMEOUT_CODES = frozenset({"native_client_timed_out", "native_client_deadline_exceeded"})
# The transport ceiling must be statically auditable even if a future
# adapter projection permits larger frames.
_MAX_REQUEST_BYTES = 4 * 1024 * 1024
_ENVELOPE_OVERHEAD_BYTES = _TRANSPORT["overhead"]
_MAX_PLAIN_BYTES = _WIRE["plain_bytes"]
_MAX_PLAIN_CHARS = _MAX_PLAIN_BYTES // 4

_ENVELOPE_KEYS = frozenset(_TRANSPORT["envelope_fields"])


class NativeHookAdapterError(RuntimeError):
    """No authoritative adapter answer; ``code`` says why, for diagnostics."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ClinePayloadError(ValueError):
    """The Cline hook payload is not a supported hook event."""


class UnsupportedHarnessError(ValueError):
    """The resident has no action adapter for this harness.

    Which harnesses can be normalized is the adapter's own registry, so a
    caller that wants to skip the envelope asks by catching this rather than
    keeping a second list beside it. It stays a ``ValueError`` because it is
    still a bad argument to anyone who was not asking the question.
    """


_Built = tuple[dict[str, object], OrderedJson]
_Builder = Callable[[bool], _Built | None]
_MEMO: ContextVar[dict[str, object] | None] = ContextVar("native_hook_adapter_memo", default=None)


@contextmanager
def hook_adapter_memo(guard_home: Path | str | None = None) -> Iterator[None]:
    """Answer repeated identical queries once within one hook invocation.

    Every query is a pure function of its request, so a hook that derives the
    same view several times pays one resident round trip, not one per call.
    Failures are never remembered, and nothing outlives the ``with`` block.

    ``guard_home`` binds the hook's own guard home for ambient adapter calls
    (presentation helpers pass no home), so they reach the resident the hook
    was routed to rather than whichever home the process happens to default to.
    """

    if _MEMO.get() is not None:
        yield
        return
    token = _MEMO.set({})
    home_token = bind_context_digest_home(Path(guard_home), remember=False) if guard_home is not None else None
    try:
        yield
    finally:
        if home_token is not None:
            reset_context_digest_home(home_token)
        _MEMO.reset(token)


def _host_facts() -> dict[str, object]:
    """The process facts Rust must not observe itself (never read from the resident)."""

    tilde_home = os.path.expanduser("~")
    resolved_home = None if tilde_home.startswith("~") else tilde_home
    try:
        cwd: str | None = os.getcwd()
    except OSError:
        cwd = None
    return {"tilde_home": resolved_home, "default_home": resolved_home, "cwd": cwd}


def _optional_text(value: object) -> str | None:
    if value is None:
        return None
    return str(value)


def _request_bytes(request: Mapping[str, object]) -> int:
    try:
        return len(json.dumps(request).encode("utf-8")) + _ENVELOPE_OVERHEAD_BYTES
    except (TypeError, ValueError):
        raise NativeHookAdapterError("native_hook_adapter_request_invalid") from None


def _remaining_seconds(deadline: float | None) -> float:
    if deadline is None:
        return _TIMEOUT_SECONDS
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NativeHookAdapterError(_DEADLINE)
    return min(_TIMEOUT_SECONDS, remaining)


def _build_request(build: _Builder, mode: str = "adapter") -> _Built:
    """Measure actual wire bytes in the order specified by the native adapter."""
    plan = _TRANSPORT[mode]
    limit = min(_MAX_REQUEST_BYTES, _TRANSPORT["limit"]) - plan["reserve"]
    encoded: dict[bool, _Built] = {}
    for compact, environment in plan["attempts"]:
        if compact not in encoded:
            built = build(compact)
            if built is None:
                if not encoded:
                    raise NativeHookAdapterError("native_hook_adapter_request_invalid")
                break
            encoded[compact] = built
        query, tagger = encoded[compact]
        if environment:
            query = {**query, "connector_env": dict(os.environ)}
        request: dict[str, object] = {**plan["frame"], "query": query}
        if _request_bytes(request) <= limit:
            return request, tagger
    raise NativeHookAdapterError(_REQUEST_TOO_LARGE)


def _call(
    build: _Builder,
    *,
    guard_home: Path | str | None,
    deadline: float | None,
    shape: str,
    runtime_status: NativeRuntimeStatus | None = None,
    required_feature: str = HOOK_ADAPTER_FEATURE,
    operation: str = "hook_adapter",
) -> object:
    try:
        home = _resolve_digest_home(Path(guard_home) if guard_home is not None else None)
    except (OSError, RuntimeError, ValueError):
        raise NativeHookAdapterError("native_hook_adapter_home_unbound") from None
    _remaining_seconds(deadline)
    request, tagger = _build_request(build)
    query = request["query"]
    memo = _MEMO.get()
    memo_key: str | None = None
    if memo is not None:
        try:
            memo_request = {"shape": shape, "operation": operation, "query": query}
            if runtime_status is not None and runtime_status.identity is not None:
                memo_request["runtime_sha256"] = runtime_status.identity.sha256
            memo_key = _canonical_request_sha256(memo_request)
        except (TypeError, ValueError):
            raise NativeHookAdapterError("native_hook_adapter_request_invalid") from None
        if memo_key in memo:
            return copy.deepcopy(memo[memo_key])
    if not ensure_resident_prerequisite(home):
        raise NativeHookAdapterError(_UNAVAILABLE)
    response, digest = _send(
        request, home, deadline, status=runtime_status, required_feature=required_feature, operation=operation
    )
    if response is None:
        # Adapter calls have no side effects: a resident that dropped one round trip (a restart,
        # a busy socket) gets one more inside the caller's budget. A second miss fails closed.
        delay = _retry_delay(deadline)
        if delay is not None:
            if delay > 0.0:
                time.sleep(delay)
            response, digest = _send(
                request, home, deadline, status=runtime_status, required_feature=required_feature, operation=operation
            )
    if deadline is not None and time.monotonic() > deadline:
        # A late answer is as unusable as none: the caller's budget is spent.
        raise NativeHookAdapterError(_DEADLINE)
    if (
        response is None
        or response.get("schema") != _RESULT_SCHEMA
        or response.get("request_id") != request["request_id"]
        or response.get("request_sha256") != digest
    ):
        raise NativeHookAdapterError(_UNAVAILABLE)
    status, code, payload = response.get("status"), response.get("code"), response.get("payload")
    if status == "error":
        _raise_rejection(code, payload, query)
    if status != "ok" or code != "ok" or payload is None:
        raise NativeHookAdapterError(_INVALID)
    try:
        if shape in {"prepare", "envelope"}:
            decoded = tagger.untag(payload)
        elif shape == "text" and isinstance(payload, dict) and set(payload) == {"text"}:
            decoded = {"text": tagger.untag(payload["text"])}
        else:
            decoded = payload
    except ValueError:
        raise NativeHookAdapterError(_INVALID) from None
    if memo is not None and memo_key is not None:
        memo[memo_key] = copy.deepcopy(decoded)
    return decoded


def _send(
    request: dict[str, object],
    home: Path,
    deadline: float | None,
    *,
    status: NativeRuntimeStatus | None = None,
    required_feature: str = HOOK_ADAPTER_FEATURE,
    operation: str = "hook_adapter",
) -> tuple[dict[str, object] | None, str]:
    request["request_id"] = f"hook-adapter-{uuid4().hex}"
    try:
        digest = "sha256:" + _canonical_request_sha256(request)
    except (TypeError, ValueError):
        raise NativeHookAdapterError("native_hook_adapter_request_invalid") from None
    record_native_resident_client_failure_code(None)
    record_native_resident_client_failure_hold_key(None)
    timeout = _remaining_seconds(deadline)
    transport_deadline = time.monotonic() + timeout
    response = _resident_request(
        operation=operation,
        request=request,
        guard_home=home,
        timeout_seconds=timeout,
        deadline_monotonic=transport_deadline if deadline is None else min(deadline, transport_deadline),
        required_feature=required_feature,
        response_schema=_RESULT_SCHEMA,
        max_request_bytes=_MAX_REQUEST_BYTES,
        status=status,
    )
    return response, digest


def _retry_delay(deadline: float | None) -> float | None:
    """How long to wait before one more attempt, or ``None`` to fail closed.

    An older client records its local hold so this caller can wait it out
    when there is still time. A refusal without a hold has already been
    handled by the native restart budget.
    """

    code = native_resident_client_failure_code()
    if code in _CLIENT_TIMEOUT_CODES:
        return None
    key = native_resident_client_failure_hold_key()
    if code == RESTART_BLOCKED_CODE and key is None:
        return None
    remaining = math.inf if deadline is None else deadline - time.monotonic()
    hold = restart_hold_seconds_remaining(key) if code == RESTART_BLOCKED_CODE and key is not None else 0.0
    return hold if remaining >= hold + _RETRY_MIN_SECONDS else None


def _raise_rejection(code: object, payload: object, query: object) -> None:
    if code == "native_hook_adapter_cline_payload" and isinstance(payload, dict) and set(payload) == {"message"}:
        message = payload["message"]
        if isinstance(message, str):
            raise ClinePayloadError(message)
    if code == "native_hook_adapter_unsupported_harness" and isinstance(payload, dict) and set(payload) == {"harness"}:
        harness = payload["harness"]
        if isinstance(harness, str) and isinstance(query, Mapping) and harness == query.get("harness"):
            raise UnsupportedHarnessError(f"Unsupported Guard harness for action normalization: {harness}")
    reason = code if isinstance(code, str) and _RESIDENT_CODE.fullmatch(code) else _UNAVAILABLE
    raise NativeHookAdapterError(reason)


def _tagged(tagger: OrderedJson, value: object) -> object:
    try:
        return tagger.tag(value)
    except OrderedValueTooLargeError:
        raise NativeHookAdapterError(_REQUEST_TOO_LARGE) from None
    except ValueError:
        raise NativeHookAdapterError("native_hook_adapter_request_invalid") from None


def native_review_input(
    harness: str,
    payload: Mapping[str, object],
    review: Mapping[str, object],
    *,
    workspace: Path | str | None,
    home_dir: Path | str | None,
    connector_candidate: bool = False,
) -> dict[str, object]:
    build = _envelope_builder(
        harness,
        _TRANSPORT["review_event"],
        payload,
        lambda facts: {**facts, **review},
        workspace=workspace,
        home_dir=home_dir,
    )
    request, _ = _build_request(build, "connector" if connector_candidate else "review")
    query = request["query"]
    assert isinstance(query, dict)
    return query


def _envelope_facts(
    harness: str,
    event_name: str,
    payload: Mapping[str, object],
    *,
    workspace: Path | str | None,
    home_dir: Path | str | None,
) -> _Built:
    """Encode the same host and payload facts for the adapter and store."""
    tagger = OrderedJson(_WIRE)
    return {
        "harness": harness,
        "event_name": event_name,
        "payload": _tagged(tagger, payload),
        "workspace": _optional_text(workspace),
        "home_dir": _optional_text(home_dir),
        "devin_project_dir": os.environ.get("DEVIN_PROJECT_DIR") or None,
        "path_env": os.environ.get("PATH") or None,
        "host": _host_facts(),
    }, tagger


def _envelope_builder(
    harness: str,
    event_name: str,
    payload: Mapping[str, object],
    query: Callable[[dict[str, object]], dict[str, object]],
    *,
    workspace: Path | str | None,
    home_dir: Path | str | None,
) -> _Builder:
    """Share request framing between live revalidation and action normalization."""

    def build(shrunk: bool) -> _Built | None:
        source = payload
        if shrunk:
            replacements = _TRANSPORT["substitutions"]
            if not any(key in payload for key in replacements):
                return None
            source = {key: replacements.get(key, value) for key, value in payload.items()}
        facts, tagger = _envelope_facts(harness, event_name, source, workspace=workspace, home_dir=home_dir)
        return query(facts), tagger

    return build


def native_action_envelope(
    harness: str,
    event_name: str,
    payload: Mapping[str, object],
    *,
    workspace: Path | str | None,
    home_dir: Path | str | None,
    guard_home: Path | str | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    """Return the resident's typed action envelope (``GuardActionEnvelope.to_dict`` shape)."""

    build = _envelope_builder(
        harness,
        event_name,
        payload,
        lambda facts: {"kind": "action_envelope", **facts},
        workspace=workspace,
        home_dir=home_dir,
    )
    result = _call(build, guard_home=guard_home, deadline=deadline, shape="envelope")
    if not isinstance(result, dict) or set(result) != _ENVELOPE_KEYS:
        raise NativeHookAdapterError(_INVALID)
    return result


def _plain(query: dict[str, object]) -> _Builder:
    # Typed string fields cannot be chunked; one that exceeds the resident's
    # string slot is refused here with the explicit size code, never cut.
    for field in query.values():
        if (
            isinstance(field, str)
            and len(field) > _MAX_PLAIN_CHARS
            and len(field.encode("utf-8", "replace")) > _MAX_PLAIN_BYTES
        ):
            raise NativeHookAdapterError(_REQUEST_TOO_LARGE)

    def build(shrunk: bool) -> _Built | None:
        return None if shrunk else (query, OrderedJson(_WIRE))

    return build


def native_command_text(
    tool_name: object,
    tool_input: object,
    *,
    guard_home: Path | str | None = None,
) -> str | None:
    """Return the command text a tool payload carries, or ``None``."""

    if not isinstance(tool_input, Mapping):
        return None
    name = tool_name if isinstance(tool_name, str) else None

    def build(shrunk: bool) -> _Built | None:
        if shrunk:
            return None
        tagger = OrderedJson(_WIRE)
        query: dict[str, object] = {
            "kind": "command_text",
            "tool_name": name,
            "tool_input": _tagged(tagger, tool_input),
        }
        return query, tagger

    result = _call(build, guard_home=guard_home, deadline=None, shape="text")
    if not isinstance(result, dict) or set(result) != {"text"}:
        raise NativeHookAdapterError(_INVALID)
    text = result["text"]
    if text is not None and not isinstance(text, str):
        raise NativeHookAdapterError(_INVALID)
    return text


def native_workspace_label(
    workspace: Path | str,
    *,
    home_dir: Path | str | None,
    guard_home: Path | str | None = None,
) -> str:
    """Return the home-relative, path-safe label for ``workspace``."""

    query: dict[str, object] = {
        "kind": "workspace_label",
        "workspace": str(workspace),
        "home_dir": _optional_text(home_dir),
        "host": _host_facts(),
    }
    result = _call(_plain(query), guard_home=guard_home, deadline=None, shape="plain")
    if not isinstance(result, dict) or set(result) != {"text"} or not isinstance(result["text"], str):
        raise NativeHookAdapterError(_INVALID)
    return result["text"]


__all__ = [
    "HOOK_ADAPTER_FEATURE",
    "ClinePayloadError",
    "NativeHookAdapterError",
    "UnsupportedHarnessError",
    "hook_adapter_memo",
    "native_action_envelope",
    "native_command_text",
    "native_review_input",
    "native_workspace_label",
]
