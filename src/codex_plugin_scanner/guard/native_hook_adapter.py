"""Send ordered payloads and host facts to the native adapter.

Oversized requests and responses fail closed. Only root output blobs the
resident redacts wholesale can be replaced before transport. Echoed strings
may reference the original request by digest to stay within the frame cap.
"""

from __future__ import annotations

import copy
import json
import os
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, cast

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
from .native_resident_revival import restart_hold_seconds_remaining

_TRANSPORT = offline_availability()["adapter_transport"]
HOOK_ADAPTER_FEATURE: str = _TRANSPORT["feature"]
_WIRE = _TRANSPORT["wire"]
_UNAVAILABLE = "native_hook_adapter_unavailable"
_INVALID = "native_hook_adapter_payload_invalid"
_DEADLINE = "native_hook_adapter_deadline_expired"
_REQUEST_TOO_LARGE = "native_hook_adapter_request_too_large"
_TIMEOUT_SECONDS = 5.0
_RETRY_MIN_SECONDS = 1.0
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


_CLIENT = {
    "feature": "ordered-adapter-client-v4",
    "command": ["ordered-adapter-client", "--stdio"],
    "max_frame": _MAX_REQUEST_BYTES + 64 * 1024,
    "reply_limit": _MAX_REQUEST_BYTES + 64 * 1024,
    "request": "request",
    "result": "result",
}


def _call(
    inputs: Mapping[str, object],
    *,
    guard_home: Path | str | None,
    deadline: float | None,
    shape: str,
    mode: str = "adapter",
    queue: dict[str, object] | None = None,
    review: Mapping[str, object] | None = None,
) -> object:
    from .native_runtime import native_runtime_status
    from .native_stdio import driver_exchange

    limit = time.monotonic() + 2 * _TIMEOUT_SECONDS + 1 if deadline is None else deadline
    home = None
    if mode == "adapter":
        try:
            home = _resolve_digest_home(Path(guard_home) if guard_home is not None else None)
        except (OSError, RuntimeError, ValueError):
            raise NativeHookAdapterError("native_hook_adapter_home_unbound") from None
    _remaining_seconds(limit)
    status = native_runtime_status(deadline_monotonic=limit)
    memo = _MEMO.get()
    memo_key: str | None = None
    request: dict[str, object] = {}
    tagger = OrderedJson(_WIRE)
    response: dict[str, object] | None = None
    encoded: dict[bool, _Built] = {}

    def forward(step: dict[str, Any]) -> dict[str, object]:
        nonlocal request, tagger, response, memo_key
        if "build" in step:
            compact, environment = step["build"]
            if compact not in encoded:
                candidate = _encode(inputs, step["layout"])
                if candidate is None:
                    return {"missing": True}
                encoded[compact] = candidate
            query, tagger = encoded[compact]
            if queue is not None:
                fields = step["fields"]
                if review is None or not isinstance(fields, dict):
                    raise NativeHookAdapterError(_INVALID)
                selected = {name: review[name] for name in fields["copy"]}
                query = {
                    **query,
                    **fields["fixed"],
                    **{k: dict(v) if isinstance(v, Mapping) else v for k, v in selected.items()},
                }
            if environment:
                query = {**query, "connector_env": dict(os.environ)}
            request = {**step["frame"], "query": query}
            size = _request_bytes(request)
            if home is None or size > step["limit"]:
                return {"bytes": size}
            if memo is not None:
                try:
                    memo_key = _canonical_request_sha256(
                        {
                            "shape": shape,
                            "query": query,
                            "home": str(home),
                            "runtime": status.identity.sha256 if status.identity is not None else None,
                        }
                    )
                except (TypeError, ValueError):
                    raise NativeHookAdapterError("native_hook_adapter_request_invalid") from None
                if memo_key in memo:
                    return {"bytes": size, "cached": True}
            if not ensure_resident_prerequisite(home):
                raise NativeHookAdapterError(_UNAVAILABLE)
            return {"bytes": size, "query": query}
        if home is None or "send" not in step:
            raise NativeHookAdapterError(_INVALID)
        if step["delay"]:
            time.sleep(step["delay"])
        request["request_id"] = step["send"]
        record_native_resident_client_failure_code(None)
        record_native_resident_client_failure_hold_key(None)
        timeout = _remaining_seconds(limit)
        response = _resident_request(
            operation=step["operation"],
            request=request,
            guard_home=home,
            timeout_seconds=timeout,
            deadline_monotonic=min(limit, time.monotonic() + timeout),
            required_feature=step["required_feature"],
            response_schema=step["response_schema"],
            max_request_bytes=_MAX_REQUEST_BYTES,
            status=status,
        )
        if response is not None:
            try:
                json.dumps(response, allow_nan=False)
            except (TypeError, ValueError):
                raise NativeHookAdapterError(_INVALID) from None
            return {"response": response}
        key = native_resident_client_failure_hold_key()
        return {
            "code": native_resident_client_failure_code(),
            "remaining": limit - time.monotonic(),
            "hold": restart_hold_seconds_remaining(key) if key is not None else None,
        }

    initial: dict[str, object] = {"mode": mode, "shape": shape}
    if queue is not None:
        initial["queue"] = queue
    result = driver_exchange(_CLIENT, limit, initial, forward, status=status, propagate=True)
    _remaining_seconds(limit)
    if not isinstance(result, dict):
        raise NativeHookAdapterError(_UNAVAILABLE)
    if result.get("prepared") is True:
        if queue is not None:
            queue.clear()
            queue.update(result)
        return request["query"]
    if result.get("cached") is True and memo is not None and memo_key is not None:
        return copy.deepcopy(memo[memo_key])
    if "message" in result:
        raise ClinePayloadError(result["message"])
    if "unsupported" in result:
        raise UnsupportedHarnessError(f"Unsupported Guard harness for action normalization: {result['unsupported']}")
    decoder = result.get("decode")
    if decoder not in ("ordered", "text", "plain") or response is None:
        code = result.get("error")
        raise NativeHookAdapterError(code if isinstance(code, str) else _UNAVAILABLE)
    payload = response["payload"]
    try:
        if decoder == "ordered":
            decoded = tagger.untag(payload)
        else:
            if not isinstance(payload, dict):
                raise ValueError
            decoded = tagger.untag(payload["text"]) if decoder == "text" else payload["text"]
            if decoded is not None and not isinstance(decoded, str):
                raise ValueError
    except ValueError:
        raise NativeHookAdapterError(_INVALID) from None
    if memo is not None and memo_key is not None:
        memo[memo_key] = copy.deepcopy(decoded)
    return decoded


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
    queue: dict[str, object] | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    if queue is not None:
        fields = offline_availability()["pre_tool"]["queue"]["live_wait_fields"]
        queue.update(
            harness=harness,
            workspace=_optional_text(workspace),
            **{key: review[key] for key in ("exact_token", "once_only_reason")},
            expired=False,
            payload={key: payload[key] for _, key in fields if key in payload},
        )
    inputs = _inputs(harness, payload, workspace, home_dir)
    if queue is None:
        if review.keys() & (inputs.keys() | {"event_name", "connector_env"}):
            raise NativeHookAdapterError(_INVALID)
        inputs.update(review)
    query = _call(
        inputs,
        guard_home=None,
        deadline=deadline,
        shape="review",
        mode="connector" if connector_candidate else "review",
        queue=queue,
        review=review,
    )
    assert isinstance(query, dict)
    return query


def _inputs(
    harness: str, payload: Mapping[str, object], workspace: Path | str | None, home_dir: Path | str | None
) -> dict[str, object]:
    return {
        "harness": harness,
        "payload": payload,
        "workspace": _optional_text(workspace),
        "home_dir": _optional_text(home_dir),
        "devin_project_dir": os.environ.get("DEVIN_PROJECT_DIR") or None,
        "path_env": os.environ.get("PATH") or None,
        "host": _host_facts(),
    }


def _encode(inputs: Mapping[str, object], layout: dict[str, Any]) -> _Built | None:
    """Apply the native field layout before a potentially oversized frame crosses the pipe."""
    query = {**inputs, **layout["fixed"]}
    tagger = OrderedJson(_WIRE)
    if key := layout["tagged"]:
        value = query[key]
        if replacements := layout.get("replace"):
            if not isinstance(value, Mapping) or not replacements.keys() & value.keys():
                return None
            value = {name: replacements.get(name, item) for name, item in value.items()}
        query[key] = _tagged(tagger, value)
    else:
        for field in query.values():
            if (
                isinstance(field, str)
                and len(field) > _MAX_PLAIN_CHARS
                and len(field.encode("utf-8", "replace")) > _MAX_PLAIN_BYTES
            ):
                raise NativeHookAdapterError(_REQUEST_TOO_LARGE)
    return query, tagger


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

    inputs = _inputs(harness, payload, workspace, home_dir)
    inputs["event_name"] = event_name
    return cast("dict[str, object]", _call(inputs, guard_home=guard_home, deadline=deadline, shape="envelope"))


def native_command_text(
    tool_name: object,
    tool_input: object,
    *,
    guard_home: Path | str | None = None,
) -> str | None:
    """Return the command text a tool payload carries, or ``None``."""

    if not isinstance(tool_input, Mapping):
        return None
    inputs = {"tool_name": tool_name if isinstance(tool_name, str) else None, "tool_input": tool_input}
    return cast("str | None", _call(inputs, guard_home=guard_home, deadline=None, shape="text"))


def native_workspace_label(
    workspace: Path | str,
    *,
    home_dir: Path | str | None,
    guard_home: Path | str | None = None,
) -> str:
    """Return the home-relative, path-safe label for ``workspace``."""

    query: dict[str, object] = {
        "workspace": str(workspace),
        "home_dir": _optional_text(home_dir),
        "host": _host_facts(),
    }
    return cast(str, _call(query, guard_home=guard_home, deadline=None, shape="plain"))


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
