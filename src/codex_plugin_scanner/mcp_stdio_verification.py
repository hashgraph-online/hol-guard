"""Bounded stdio discovery and protocol evidence for MCP servers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from .integrations.scanner_subprocess import run_bounded_scanner_process, scrubbed_scanner_env
from .verification_case import RuntimeTrace, VerificationCase
from .version import __version__

MCP_PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25")
MCP_BEHAVIOR_TIMEOUT_SECONDS = 5.0
MCP_BEHAVIOR_METHODS = ("tools/list", "resources/list", "prompts/list")


def _resolve_mcp_stdio_command(plugin_dir: Path, server: object) -> tuple[list[str] | None, str | None]:
    if not isinstance(server, dict):
        return None, "MCP stdio server entry must be an object"
    raw_command = server.get("command")
    if not isinstance(raw_command, str) or not raw_command.strip():
        return None, "MCP stdio server command is missing"
    command_parts = [raw_command.strip()]
    raw_args = server.get("args", [])
    if not isinstance(raw_args, list) or not all(isinstance(value, str) for value in raw_args):
        return None, "MCP stdio server args must be a string array"
    configured_env = server.get("env")
    if configured_env:
        return None, "MCP stdio behavior probes never pass configured environment variables"
    executable = Path(command_parts[0])
    if not executable.is_absolute():
        resolved = shutil.which(command_parts[0])
        if resolved is None:
            return None, f'MCP stdio executable "{command_parts[0]}" was not found on PATH'
        executable = Path(resolved)
    try:
        resolved_executable = executable.resolve(strict=True)
    except (OSError, RuntimeError):
        return None, "MCP stdio executable could not be resolved"
    if not resolved_executable.is_file() or not os.access(resolved_executable, os.X_OK):
        return None, "MCP stdio executable must be an executable file"
    workspace = plugin_dir.resolve()
    launcher = executable.absolute()
    for candidate in (resolved_executable, launcher):
        try:
            candidate.relative_to(workspace)
        except ValueError:
            continue
        return None, "MCP stdio executable must be outside the plugin workspace"
    return [str(executable.absolute()), *command_parts[1:], *raw_args], None


def _mcp_request(request_id: int, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
    request: dict[str, object] = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        request["params"] = params
    return request


def _mcp_probe_input(protocol_version: str) -> str:
    client_info = {"name": "hol-plugin-scanner", "version": __version__}
    if protocol_version == MCP_PROTOCOL_VERSIONS[0]:
        envelope = {
            "io.modelcontextprotocol/protocolVersion": protocol_version,
            "io.modelcontextprotocol/clientInfo": client_info,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        requests: list[dict[str, object]] = [_mcp_request(1, "server/discover", {"_meta": envelope})]
        requests.extend(
            _mcp_request(index, method, {"_meta": envelope})
            for index, method in enumerate(MCP_BEHAVIOR_METHODS, start=2)
        )
        return "".join(json.dumps(request, separators=(",", ":")) + "\n" for request in requests)
    requests: list[dict[str, object]] = [
        _mcp_request(
            1,
            "initialize",
            {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": client_info,
            },
        ),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]
    requests.extend(_mcp_request(index, method, {}) for index, method in enumerate(MCP_BEHAVIOR_METHODS, start=2))
    return "".join(json.dumps(request, separators=(",", ":")) + "\n" for request in requests)


def _parse_mcp_messages(stdout: str | bytes) -> list[dict[str, object]]:
    """Parse MCP stdio while honoring Content-Length in bytes, not characters."""

    raw = stdout.encode("utf-8") if isinstance(stdout, str) else stdout
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("MCP stdio output is not valid UTF-8") from exc
    messages: list[dict[str, object]] = []
    decoder = json.JSONDecoder()
    cursor = 0
    frames_seen = 0
    max_frames = (len(MCP_BEHAVIOR_METHODS) + 2) * 8
    parse_budget = max(1, len(raw) * 2)
    while cursor < len(raw):
        parse_budget -= 1
        if parse_budget < 0:
            raise ValueError("MCP stdio output exceeded the parser work budget")
        while cursor < len(raw) and raw[cursor] in b" \t\r\n":
            cursor += 1
        if cursor >= len(raw):
            break
        frames_seen += 1
        if frames_seen > max_frames:
            raise ValueError("MCP stdio output exceeded the message budget")
        crlf_end = raw.find(b"\r\n\r\n", cursor)
        lf_end = raw.find(b"\n\n", cursor)
        if crlf_end < 0 or (0 <= lf_end < crlf_end):
            header_separator = b"\n\n"
            header_end = lf_end
        else:
            header_separator = b"\r\n\r\n"
            header_end = crlf_end
        if header_end >= 0 and raw[cursor : cursor + 15].lower().startswith(b"content-length:"):
            try:
                header = raw[cursor:header_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("MCP stdio Content-Length header is not ASCII") from exc
            length_match = re.search(r"(?im)^content-length:\s*(\d+)\s*$", header)
            cursor = header_end + len(header_separator)
            if length_match is None:
                raise ValueError("MCP stdio Content-Length header is invalid")
            length = int(length_match.group(1))
            candidate_bytes = raw[cursor : cursor + length]
            if len(candidate_bytes) != length:
                raise ValueError("MCP stdio Content-Length frame is truncated")
            try:
                candidate = candidate_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("MCP stdio Content-Length frame is not valid UTF-8") from exc
            cursor += length
        else:
            try:
                suffix = raw[cursor:].decode("utf-8")
                leading = len(suffix) - len(suffix.lstrip())
                value, next_cursor = decoder.raw_decode(suffix.lstrip())
            except json.JSONDecodeError:
                raise ValueError("MCP stdio output contains a non-JSON message") from None
            consumed_text = suffix[: leading + next_cursor]
            cursor += len(consumed_text.encode("utf-8"))
            if isinstance(value, dict) and value.get("jsonrpc") == "2.0":
                messages.append(value)
                continue
            raise ValueError("MCP stdio output contains an invalid JSON-RPC message")
        try:
            value = json.loads(candidate)
        except json.JSONDecodeError:
            raise ValueError("MCP stdio Content-Length frame is not valid JSON") from None
        if isinstance(value, dict) and value.get("jsonrpc") == "2.0":
            messages.append(value)
            continue
        raise ValueError("MCP stdio Content-Length frame is not a JSON-RPC message")
    return messages


def _mcp_trace_summary(messages: list[dict[str, object]]) -> str:
    allowed_result_keys = {
        "protocolVersion",
        "supportedVersions",
        "capabilities",
        "tools",
        "resources",
        "prompts",
        "tasks",
        "extensions",
    }
    allowed_capabilities = {"tools", "resources", "prompts", "logging", "completions", "tasks", "extensions"}
    summary: list[dict[str, object]] = []
    for message in messages:
        entry: dict[str, object] = {}
        if isinstance(message.get("id"), int):
            entry["id"] = message["id"]
        error = message.get("error")
        if isinstance(error, dict):
            error_code = error.get("code")
            if isinstance(error_code, int):
                entry["errorCode"] = error_code
        result = message.get("result")
        if isinstance(result, dict):
            entry["resultKeys"] = sorted(str(key) for key in result if str(key) in allowed_result_keys)
            if "resultType" in result:
                entry["resultComplete"] = result["resultType"] == "complete"
            if result.get("nextCursor") is not None:
                entry["hasNextPage"] = True
            for field in ("tools", "resources", "prompts", "tasks", "extensions"):
                value = result.get(field)
                if isinstance(value, list):
                    entry[f"{field}Count"] = len(value)
            capabilities = result.get("capabilities")
            if isinstance(capabilities, dict):
                entry["capabilities"] = sorted(str(key) for key in capabilities if str(key) in allowed_capabilities)
            protocol = result.get("protocolVersion")
            if isinstance(protocol, str) and protocol in MCP_PROTOCOL_VERSIONS:
                entry["protocolVersion"] = protocol
            supported_versions = result.get("supportedVersions")
            if isinstance(supported_versions, list):
                entry["supportedVersions"] = [
                    version for version in MCP_PROTOCOL_VERSIONS if version in supported_versions
                ]
        summary.append(entry)
    return json.dumps(summary, sort_keys=True, separators=(",", ":"))


def _valid_modern_mcp_discovery(result: object) -> bool:
    if not isinstance(result, dict):
        return False
    supported_versions = result.get("supportedVersions")
    return (
        result.get("resultType") == "complete"
        and isinstance(result.get("capabilities"), dict)
        and isinstance(supported_versions, list)
        and all(isinstance(version, str) for version in supported_versions)
        and MCP_PROTOCOL_VERSIONS[0] in supported_versions
    )


def probe_mcp_stdio_server(
    plugin_dir: Path,
    name: str,
    server: object,
) -> tuple[list[VerificationCase], RuntimeTrace | None]:
    command, command_error = _resolve_mcp_stdio_command(plugin_dir, server)
    if command is None:
        return [
            VerificationCase(
                "mcp", f"stdio execution:{name}", False, command_error or "Unsafe MCP stdio command", "sandbox"
            )
        ], None
    with tempfile.TemporaryDirectory(prefix="hol-guard-mcp-home-") as isolated_home:
        env = scrubbed_scanner_env(
            explicit={
                "HOME": isolated_home,
                "TMPDIR": isolated_home,
                "XDG_CONFIG_HOME": isolated_home,
                "XDG_CACHE_HOME": isolated_home,
                "XDG_DATA_HOME": isolated_home,
                "XDG_STATE_HOME": isolated_home,
            }
        )

        def run_probe(protocol_version: str):
            return run_bounded_scanner_process(
                command,
                env=env,
                timeout_seconds=MCP_BEHAVIOR_TIMEOUT_SECONDS,
                input_text=_mcp_probe_input(protocol_version),
                deny_network=True,
                stdin_close_markers=tuple(f'"id":{index}' for index in range(1, len(MCP_BEHAVIOR_METHODS) + 2)),
            )

        try:
            result = run_probe(MCP_PROTOCOL_VERSIONS[0])
        except (OSError, RuntimeError, ValueError) as exc:
            return [
                VerificationCase(
                    "mcp",
                    f"stdio execution:{name}",
                    False,
                    f"Bounded behavior probe could not start safely: {exc}",
                    "sandbox",
                )
            ], None
    try:
        messages = _parse_mcp_messages(result.stdout_bytes or result.stdout)
    except ValueError as exc:
        return [VerificationCase("mcp", f"stdio protocol:{name}", False, str(exc), "protocol")], None
    initialize = next((message for message in messages if message.get("id") == 1), None)
    init_result = initialize.get("result") if isinstance(initialize, dict) else None
    protocol_version = MCP_PROTOCOL_VERSIONS[0] if _valid_modern_mcp_discovery(init_result) else None
    if protocol_version is None:
        with tempfile.TemporaryDirectory(prefix="hol-guard-mcp-home-") as fallback_home:
            env.update(
                {
                    "HOME": fallback_home,
                    "TMPDIR": fallback_home,
                    "XDG_CONFIG_HOME": fallback_home,
                    "XDG_CACHE_HOME": fallback_home,
                    "XDG_DATA_HOME": fallback_home,
                    "XDG_STATE_HOME": fallback_home,
                }
            )
            try:
                result = run_probe(MCP_PROTOCOL_VERSIONS[1])
                messages = _parse_mcp_messages(result.stdout_bytes or result.stdout)
            except (OSError, RuntimeError, ValueError) as exc:
                return [VerificationCase("mcp", f"stdio protocol:{name}", False, str(exc), "protocol")], None
        initialize = next((message for message in messages if message.get("id") == 1), None)
        init_result = initialize.get("result") if isinstance(initialize, dict) else None
        negotiated_version = init_result.get("protocolVersion") if isinstance(init_result, dict) else None
        if negotiated_version == MCP_PROTOCOL_VERSIONS[1]:
            protocol_version = MCP_PROTOCOL_VERSIONS[1]
    capabilities = init_result.get("capabilities") if isinstance(init_result, dict) else None
    allowed_capabilities = {"tools", "resources", "prompts", "logging", "completions", "tasks", "extensions"}
    capability_names = (
        tuple(sorted(str(key) for key in capabilities if str(key) in allowed_capabilities))
        if isinstance(capabilities, dict)
        else ()
    )
    discovery_fields = {2: "tools", 3: "resources", 4: "prompts"}
    advertised_fields = set(capability_names) & set(discovery_fields.values())
    required_fields = advertised_fields or {"tools"}
    successful_fields: set[str] = set()
    paginated_fields: set[str] = set()
    omitted_result_type = "complete" if protocol_version == MCP_PROTOCOL_VERSIONS[1] else None
    for request_id, field in discovery_fields.items():
        for message in messages:
            result_value = message.get("result")
            if (
                message.get("id") == request_id
                and isinstance(result_value, dict)
                and isinstance(result_value.get(field), list)
                and protocol_version is not None
                and result_value.get("resultType", omitted_result_type) == "complete"
            ):
                if result_value.get("nextCursor") is not None:
                    paginated_fields.add(field)
                else:
                    successful_fields.add(field)
    discovery_complete = required_fields.issubset(successful_fields) and required_fields.isdisjoint(paginated_fields)
    if discovery_complete:
        discovery_message = f"MCP discovery responses were observed for {', '.join(sorted(successful_fields))}"
    elif required_fields & paginated_fields:
        discovery_message = "MCP discovery reported additional pages that this probe did not inspect"
    else:
        discovery_message = "MCP discovery did not return successful responses for the advertised surfaces"
    summary = _mcp_trace_summary(messages)
    stderr_digest = hashlib.sha256(result.stderr.encode()).hexdigest()
    redacted_stderr = f"[stderr redacted; {len(result.stderr.encode())} bytes; sha256={stderr_digest}]"
    evidence_hash = hashlib.sha256(f"{summary}\n{stderr_digest}\n{discovery_complete}".encode()).hexdigest()
    trace = RuntimeTrace(
        component="mcp",
        name="stdio",
        # Any argument, including the executable path, can carry private data.
        command=(),
        returncode=result.returncode,
        stdout=summary,
        stderr=redacted_stderr,
        timed_out=result.timed_out,
        protocol_version=protocol_version if protocol_version in MCP_PROTOCOL_VERSIONS else None,
        transport="stdio",
        capabilities=tuple(sorted(successful_fields - paginated_fields)) if discovery_complete else (),
        discovery_complete=discovery_complete,
        evidence_hash=evidence_hash,
    )
    cases = [
        VerificationCase(
            "mcp",
            f"stdio launch:{name}",
            result.returncode == 0 and not result.timed_out,
            "Bounded stdio process exited cleanly"
            if result.returncode == 0 and not result.timed_out
            else "Bounded stdio process did not exit cleanly",
            "pass" if result.returncode == 0 and not result.timed_out else "runtime",
        ),
        VerificationCase(
            "mcp",
            f"stdio initialize:{name}",
            isinstance(init_result, dict),
            "MCP discovery returned a result"
            if protocol_version == MCP_PROTOCOL_VERSIONS[0] and isinstance(init_result, dict)
            else "MCP initialize returned a result"
            if isinstance(init_result, dict)
            else "MCP lifecycle request did not return a valid result",
            "pass" if isinstance(init_result, dict) else "protocol",
        ),
        VerificationCase(
            "mcp",
            f"stdio protocol:{name}",
            protocol_version in MCP_PROTOCOL_VERSIONS,
            f"MCP protocol {protocol_version} is supported"
            if protocol_version in MCP_PROTOCOL_VERSIONS
            else "MCP server did not negotiate a supported protocol version",
            "modern-protocol"
            if protocol_version == MCP_PROTOCOL_VERSIONS[0]
            else "legacy-protocol"
            if protocol_version
            else "protocol",
        ),
        VerificationCase(
            "mcp",
            f"stdio discovery:{name}",
            discovery_complete,
            discovery_message,
            "read-only-probe" if discovery_complete else "protocol",
        ),
        VerificationCase(
            "mcp",
            f"stdio side effects:{name}",
            True,
            "Probe used initialization and read-only discovery methods only",
            "read-only-probe",
        ),
    ]
    return cases, trace
