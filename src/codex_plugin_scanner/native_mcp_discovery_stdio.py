"""Native passive stdio discovery route using the existing scanner containment.

The adapter accepts only a command that the existing stdio resolver has
already validated and is called after its exact skill-origin check.
"""

from __future__ import annotations

import subprocess
import tempfile
import time
from dataclasses import fields, replace
from typing import Any

from codex_plugin_scanner.integrations.scanner_subprocess import (
    run_bounded_scanner_process,
    scrubbed_scanner_env,
)
from codex_plugin_scanner.mcp_skill_integrity import SkillSnapshot
from codex_plugin_scanner.mcp_stdio_capabilities import (
    MCP_PROTOCOL_VERSIONS,
    SUPPORTED_VERSIONS,
)
from codex_plugin_scanner.verification_case import RuntimeTrace, VerificationCase
from codex_plugin_scanner.version import __version__

from .mcp_stdio_protocol import _mcp_probe_messages
from .native_mcp_discovery_callbacks import valid_digest
from .native_mcp_discovery_compat import CaptureBinding, PassiveHistory
from .native_mcp_discovery_final import finalize
from .native_mcp_discovery_session import NativeDiscoveryExchange
from .native_mcp_discovery_transport import (
    DiscoveryDeadlineExpiredError,
    DiscoveryUnavailableError,
    PinnedDiscoveryTransport,
)

PROCESS_TIMEOUT = 5.0
FINAL_TIMEOUT = 5.0


class NativeProtocolDiagnosticError(ValueError):
    pass


def _materialize(result: dict[str, Any], name: str, origin: str | None) -> tuple[list[VerificationCase], RuntimeTrace]:
    raw_cases, raw_trace = result["cases"], result["trace"]
    case_keys = {field.name for field in fields(VerificationCase)}
    trace_keys = {field.name for field in fields(RuntimeTrace)}
    if (
        not isinstance(raw_cases, list)
        or not 5 <= len(raw_cases) <= 7
        or not isinstance(raw_trace, dict)
        or set(raw_trace) != trace_keys
    ):
        raise DiscoveryUnavailableError("Unexpected native evidence shape")
    cases = []
    for raw in raw_cases:
        if (
            not isinstance(raw, dict)
            or set(raw) != case_keys
            or type(raw["passed"]) is not bool
            or raw["component"] != "mcp"
            or not isinstance(raw["name"], str)
            or not raw["name"].endswith(":" + name)
            or not isinstance(raw["message"], str)
            or not isinstance(raw["classification"], str)
        ):
            raise DiscoveryUnavailableError("Unexpected native discovery case")
        cases.append(VerificationCase(**raw))
    trace = dict(raw_trace)
    if (
        trace["component"] != "mcp"
        or trace["name"] != "stdio"
        or trace["transport"] != "stdio"
        or trace["command"] != []
        or trace["redacted"] is not True
        or trace["evidence_type"] != "behavior"
        or trace["authorization_metadata"] is not None
        or trace["remote_rate_limit"] is not None
        or trace["protocol_version"] not in (None, *SUPPORTED_VERSIONS)
        or type(trace["discovery_complete"]) is not bool
        or not isinstance(trace["capabilities"], list)
        or not all(isinstance(k, str) for k in trace["capabilities"])
        or not isinstance(trace["stdout"], str)
        or not isinstance(trace["stderr"], str)
        or not valid_digest(trace["evidence_hash"])
    ):
        raise DiscoveryUnavailableError("Unexpected native discovery trace")
    for key in ("skill_manifest_sha256", "tool_inventory_sha256"):
        if trace[key] is not None and not valid_digest(trace[key]):
            raise DiscoveryUnavailableError("Unexpected native digest")
    snapshot = trace["skill_snapshot"]
    if snapshot is not None:
        if not isinstance(snapshot, dict) or set(snapshot) != {field.name for field in fields(SkillSnapshot)}:
            raise DiscoveryUnavailableError("Unexpected native skill snapshot")
        if (
            not valid_digest(snapshot["origin_sha256"])
            or snapshot["origin_sha256"] != origin
            or not valid_digest(snapshot["manifest_sha256"])
            or snapshot["manifest_sha256"] != trace["skill_manifest_sha256"]
            or type(snapshot["file_count"]) is not int
            or snapshot["file_count"] <= 0
            or type(snapshot["ttl_ms"]) is not int
            or not 0 <= snapshot["ttl_ms"] < 2**53
            or snapshot["cache_scope"] not in ("private", "public")
            or not trace["discovery_complete"]
        ):
            raise DiscoveryUnavailableError("Unbound native skill snapshot")
        trace["skill_snapshot"] = SkillSnapshot(**snapshot)
    trace["capabilities"] = tuple(trace["capabilities"])
    trace["command"] = ()
    return cases, RuntimeTrace(**trace)


def probe_selected(
    command: list[str],
    name: str,
    skill_uri: str | None,
    origin: str | None,
    transport: PinnedDiscoveryTransport,
    *,
    process_runner=None,
):
    failure = VerificationCase(
        "mcp",
        f"stdio execution:{name}",
        False,
        "Bounded behavior probe could not start safely",
        "sandbox",
    )

    runner = run_bounded_scanner_process if process_runner is None else process_runner

    def attempt(protocol: str):
        # Begin must succeed before the process is launched. The same selected
        # runtime is retained through both discovery attempts and finalization.
        native_deadline = time.monotonic() + PROCESS_TIMEOUT

        def set_exchange_deadline(deadline: float) -> None:
            nonlocal native_deadline
            native_deadline = deadline

        def exchange_call(wire: bytes) -> bytes:
            return transport.call(wire, deadline=native_deadline)

        exchange = NativeDiscoveryExchange(exchange_call, protocol, __version__, skill_uri)
        history = PassiveHistory()
        compatible_pages = None
        compatible_capture = CaptureBinding()
        callback_expired = False

        def advance(capture: bytes):
            nonlocal compatible_pages, callback_expired
            if compatible_pages is not None:
                compatible_capture.observe(capture)
                return compatible_pages.advance(capture)
            migrated = history.transition(capture, protocol, skill_uri)
            if migrated is not None:
                compatible_pages, response = migrated
                compatible_capture.observe(capture)
                return response
            try:
                response = exchange.advance(capture)
            except DiscoveryDeadlineExpiredError:
                # No reply from an uncertain helper is issued. Keep the
                # process's captured bytes for a failed, bound timeout trace.
                compatible_capture.observe(capture)
                callback_expired = True
                return b"", True
            history.remember(capture, response)
            return response

        with tempfile.TemporaryDirectory(prefix="hol-guard-mcp-home-") as home:
            env = scrubbed_scanner_env(
                explicit={
                    key: home
                    for key in (
                        "HOME",
                        "TMPDIR",
                        "XDG_CONFIG_HOME",
                        "XDG_CACHE_HOME",
                        "XDG_DATA_HOME",
                        "XDG_STATE_HOME",
                    )
                }
            )
            result = runner(
                command,
                env=env,
                timeout_seconds=PROCESS_TIMEOUT,
                input_text=exchange.initial.decode("ascii"),
                deny_network=True,
                stdin_exchange=advance,
                stdin_exchange_deadline=set_exchange_deadline,
            )
        if callback_expired:
            result = replace(result, timed_out=True)
        capture = result.stdout_bytes if result.stdout_bytes is not None else result.stdout.encode()
        stderr = result.stderr_bytes if result.stderr_bytes is not None else result.stderr.encode()
        if callback_expired:
            # The failed callback did not produce a verified new native
            # state. Bind its observed prefix but do not switch parsers now.
            compatible_capture.observe(capture)
        elif compatible_pages is None:
            # A final read may never have reached stdin_exchange. Recover the
            # exact prior state, without treating newly parsed requests as sent.
            compatible_pages = history.restore(capture, protocol, skill_uri)
        if compatible_pages is not None:
            compatible_capture.observe(capture)
            from .native_mcp_discovery_compat import project_observed_stdio

            try:
                return project_observed_stdio(result, compatible_pages, protocol, name, skill_uri, origin)
            except (ValueError, RecursionError) as exc:
                raise NativeProtocolDiagnosticError(str(exc)) from exc
        final_deadline = time.monotonic() + FINAL_TIMEOUT

        def final_call(wire: bytes) -> bytes:
            return transport.call(wire, deadline=final_deadline)

        try:
            finalized = finalize(
                final_call,
                exchange.state,
                capture,
                name,
                result.returncode,
                result.timed_out,
                stderr,
                protocol == MCP_PROTOCOL_VERSIONS[0],
                origin,
            )
        except (DiscoveryUnavailableError, ValueError):
            # Diagnostics are permitted only from the captured bytes. This
            # never retries the server or accepts a host-computed allow.
            try:
                _mcp_probe_messages(result, session=protocol != MCP_PROTOCOL_VERSIONS[0])
            except (ValueError, RecursionError) as exc:
                raise NativeProtocolDiagnosticError(str(exc)) from exc
            raise
        cases, trace = _materialize(finalized, name, origin)
        if callback_expired and (trace.discovery_complete or all(case.passed for case in cases)):
            raise DiscoveryUnavailableError("Expired exchange returned a completed discovery")
        return cases, trace

    try:
        cases, trace = attempt(MCP_PROTOCOL_VERSIONS[0])
        if trace.protocol_version is None and trace.returncode == 0 and not trace.timed_out:
            # This is the existing clean protocol negotiation, never a replay
            # after an uncertain native response, timeout, or failed launch.
            cases, trace = attempt(MCP_PROTOCOL_VERSIONS[1])
        return cases, trace
    except NativeProtocolDiagnosticError as exc:
        return [VerificationCase("mcp", f"stdio protocol:{name}", False, str(exc), "protocol")], None
    except (
        OSError,
        RuntimeError,
        ValueError,
        TypeError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        return [failure], None
