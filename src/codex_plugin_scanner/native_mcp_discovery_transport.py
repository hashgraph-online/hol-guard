"""Private scanner discovery adapter, pinned to one selected native runtime."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass

from codex_plugin_scanner.guard import native_runtime as native
from codex_plugin_scanner.guard.native_process_stop_scope import native_process_stop_requested
from codex_plugin_scanner.guard.native_runtime_absence import native_runtime_hostless
from codex_plugin_scanner.guard.native_runtime_values import NativeRuntimeIdentity, NativeRuntimeStatus

FEATURE = "native-scanner-mcp-discovery-deep-v2"
COMMAND = "scanner-mcp-discovery"
MAX_WIRE = 2 * 1024 * 1024


class DiscoveryUnavailableError(RuntimeError):
    """Uncertain native selection or response; never replay a launched probe."""


class DiscoveryDeadlineExpiredError(TimeoutError):
    """The existing bounded discovery deadline elapsed."""


def _verified(status: NativeRuntimeStatus) -> bool:
    return status.available and status.compatible and status.identity is not None and status.capabilities is not None


@dataclass(frozen=True)
class PinnedDiscoveryTransport:
    identity: NativeRuntimeIdentity
    bundled: bool

    def _current(self, deadline: float) -> NativeRuntimeStatus:
        if self.bundled:
            return native.native_bundled_helper_status(deadline_monotonic=deadline)
        return native.native_runtime_status(deadline_monotonic=deadline)

    def _assert_current(self, deadline: float) -> None:
        current = self._current(deadline)
        if native_process_stop_requested():
            raise DiscoveryUnavailableError("Native scanner selection stopped")
        if time.monotonic() >= deadline:
            raise DiscoveryDeadlineExpiredError("Native scanner deadline expired")
        if (
            not _verified(current)
            or current.identity != self.identity
            or current.capabilities is None
            or FEATURE not in current.capabilities.features
            or (self.bundled and current.manifest is None)
        ):
            raise DiscoveryUnavailableError("Native scanner identity changed or is unavailable")

    def call(self, wire: bytes, *, deadline: float) -> bytes:
        if native_process_stop_requested() or len(wire) > MAX_WIRE:
            raise DiscoveryUnavailableError("Native scanner request unavailable")
        if time.monotonic() >= deadline:
            raise DiscoveryDeadlineExpiredError("Native scanner deadline expired")
        self._assert_current(deadline)
        time_left = deadline - time.monotonic()
        if time_left <= 0:
            raise DiscoveryDeadlineExpiredError("Native scanner deadline expired")
        try:
            answer = native._run_native_process(
                self.identity.path,
                (COMMAND, "--stdin"),
                input_text=wire.decode("ascii"),
                timeout_seconds=time_left,
                output_limit=MAX_WIRE,
                bounded_input_deadline=deadline,
            )
        except (OSError, RuntimeError, UnicodeError, ValueError) as exc:
            if not native_process_stop_requested() and time.monotonic() >= deadline:
                raise DiscoveryDeadlineExpiredError("Native scanner deadline expired") from exc
            raise DiscoveryUnavailableError("Native scanner request failed") from exc
        if native_process_stop_requested():
            raise DiscoveryUnavailableError("Native scanner response unavailable")
        if time.monotonic() >= deadline:
            raise DiscoveryDeadlineExpiredError("Native scanner deadline expired")
        if answer is None:
            raise DiscoveryUnavailableError("Native scanner response unavailable")
        self._assert_current(deadline)
        response = answer.encode("utf-8")
        if len(response) > MAX_WIRE:
            raise DiscoveryUnavailableError("Native scanner response exceeded bound")
        return response


def select(*, deadline: float) -> PinnedDiscoveryTransport | None:
    """None is positive prior-runtime or hostless evidence, not a probe failure."""
    if native_process_stop_requested():
        raise DiscoveryUnavailableError("Native scanner selection unavailable")
    if time.monotonic() >= deadline:
        raise DiscoveryDeadlineExpiredError("Native scanner selection deadline expired")
    hostless = native_runtime_hostless()
    status = native.native_runtime_status(deadline_monotonic=deadline)
    if native_process_stop_requested():
        raise DiscoveryUnavailableError("Native scanner selection stopped")
    if time.monotonic() >= deadline:
        raise DiscoveryDeadlineExpiredError("Native scanner selection deadline expired")
    if _verified(status):
        if status.identity is None or status.capabilities is None:
            raise DiscoveryUnavailableError("Native scanner selection is incomplete")
        if FEATURE in status.capabilities.features:
            return PinnedDiscoveryTransport(status.identity, False)
        bundled = native.native_bundled_helper_status(deadline_monotonic=deadline)
        if native_process_stop_requested():
            raise DiscoveryUnavailableError("Bundled scanner selection stopped")
        if time.monotonic() >= deadline:
            raise DiscoveryDeadlineExpiredError("Native scanner selection deadline expired")
        if _verified(bundled) and bundled.manifest is not None:
            if bundled.identity is None or bundled.capabilities is None:
                raise DiscoveryUnavailableError("Bundled scanner selection is incomplete")
            if FEATURE in bundled.capabilities.features:
                return PinnedDiscoveryTransport(bundled.identity, True)
        # A compatible prior runtime is not an unknown/probe-failed runtime.
        # However, if a different bundled candidate exists but was rejected,
        # the prior compatibility is not sufficient to dismiss that failure.
        candidate = native._bundled_runtime_candidate()
        if status.manifest is not None or _verified(bundled):
            return None
        try:
            candidate.lstat()
            raise DiscoveryUnavailableError("A bundled scanner helper could not be verified")
        except FileNotFoundError:
            try:
                candidate.with_name("runtime-manifest.json").lstat()
                raise DiscoveryUnavailableError("A bundled scanner manifest has no verified executable")
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise DiscoveryUnavailableError("Bundled scanner manifest is unreadable") from exc
        except OSError as exc:
            raise DiscoveryUnavailableError("Bundled scanner helper is unreadable") from exc
    if (
        not status.available
        and status.identity is None
        and status.mode != "force"
        and hostless
        and native_runtime_hostless()
    ):
        return None
    raise DiscoveryUnavailableError("Native scanner selection failed")


_DIAGNOSTIC_SCHEMA = "guard.scanner-mcp-discovery-diagnostic.v1"
_DIAGNOSTIC_MESSAGES = frozenset(
    {
        "MCP stdio output exceeded the message budget",
        "MCP stdio output is not valid UTF-8",
        "MCP stdio output exceeded the parser work budget",
        "MCP stdio Content-Length header is invalid",
        "MCP stdio Content-Length header is not ASCII",
        "MCP stdio Content-Length frame is truncated",
        "MCP stdio Content-Length frame is not valid UTF-8",
        "MCP stdio Content-Length frame is not valid JSON",
        "MCP stdio output contains a non-JSON message",
        "Expected one HTTP response body",
        "Unexpected MCP batch",
        "MCP stdio output contains an invalid JSON-RPC message",
        "Invalid MCP discovery batch member",
        "Invalid MCP stdio JSON field or number",
    }
)


def diagnose_capture(call, capture: bytes, *, session: bool) -> str | None:
    from .guard.strict_json_pairs import unique_json_object

    if len(capture) > 256 * 1024:
        return None
    wire = json.dumps(
        {
            "schema": _DIAGNOSTIC_SCHEMA,
            "operation": "diagnose",
            "capture_base64": base64.b64encode(capture).decode("ascii"),
            "session": session,
        },
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    raw = call(wire)
    if not isinstance(raw, bytes) or len(raw) > 4096:
        raise DiscoveryUnavailableError("Invalid native diagnostic response")
    result = json.loads(raw, object_pairs_hook=unique_json_object)
    if (
        not isinstance(result, dict)
        or set(result) != {"schema", "request_sha256", "message"}
        or result["schema"] != _DIAGNOSTIC_SCHEMA
        or result["request_sha256"] != hashlib.sha256(wire).hexdigest()
        or (result["message"] is not None and result["message"] not in _DIAGNOSTIC_MESSAGES)
    ):
        raise DiscoveryUnavailableError("Unbound native diagnostic reply")
    return result["message"]
