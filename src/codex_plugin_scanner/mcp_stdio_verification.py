"""Bounded stdio discovery and protocol evidence for MCP servers."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .integrations.scanner_process_io import ScannerProcessResult
from .integrations.scanner_subprocess import (
    run_bounded_scanner_process,
    scrubbed_scanner_env,
)
from .mcp_skill_integrity import SkillSnapshot, agrees_with_catalog, skill_origin
from .mcp_stdio_capabilities import (
    _DISCOVERY_FIELDS,
    MCP_PROTOCOL_VERSIONS,
    SUPPORTED_VERSIONS,
    _valid_legacy_mcp_initialization,
    _valid_modern_mcp_discovery,
    valid_list_cache,
)
from .mcp_stdio_protocol import (
    _complete_list_result,
    _lifecycle_result,
    _mcp_probe_input,
    _mcp_probe_messages,
    _mcp_responses_by_id,
    _McpDiscoveryPages,
    _tool_inventory,
)
from .mcp_stdio_summary import _mcp_trace_summary
from .verification_case import RuntimeTrace, VerificationCase

MCP_BEHAVIOR_TIMEOUT_SECONDS = 5.0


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
        return (
            None,
            "MCP stdio behavior probes never pass configured environment variables",
        )
    executable = Path(command_parts[0])
    if not executable.is_absolute():
        resolved = shutil.which(command_parts[0])
        if resolved is None:
            return None, "MCP stdio executable was not found on PATH"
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


def probe_mcp_stdio_server(
    plugin_dir: Path,
    name: str,
    server: object,
    *,
    skill_uri: str | None = None,
    expected_origin: str | None = None,
) -> tuple[list[VerificationCase], RuntimeTrace | None]:
    command, command_error = _resolve_mcp_stdio_command(plugin_dir, server)
    if command is None:
        return [
            VerificationCase(
                "mcp",
                f"stdio execution:{name}",
                False,
                command_error or "Unsafe MCP stdio command",
                "sandbox",
            )
        ], None
    origin = skill_origin(name, command, skill_uri) if skill_uri is not None else None
    if expected_origin is not None and origin != expected_origin.lower():
        return [
            VerificationCase(
                "mcp",
                "Skill origin",
                False,
                "Skill address or launch command changed. Server was not started.",
                "skill-origin-changed",
            )
        ], None
    launch_failure = VerificationCase(
        "mcp",
        f"stdio execution:{name}",
        False,
        "Bounded behavior probe could not start safely",
        "sandbox",
    )
    import time

    from .native_mcp_discovery_stdio import probe_selected
    from .native_mcp_discovery_transport import DiscoveryDeadlineExpiredError, DiscoveryUnavailableError, select

    try:
        selected_native = select(deadline=time.monotonic() + 20.0)
    except (DiscoveryDeadlineExpiredError, DiscoveryUnavailableError):
        return [launch_failure], None
    if selected_native is not None:
        return probe_selected(
            command, name, skill_uri, origin, selected_native, process_runner=run_bounded_scanner_process
        )
    # Only verified older runtime or positive hostless evidence reaches the
    # unchanged compatibility route below.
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
            pages = _McpDiscoveryPages(protocol_version, skill_uri=skill_uri)
            result = run_bounded_scanner_process(
                command,
                env=env,
                timeout_seconds=MCP_BEHAVIOR_TIMEOUT_SECONDS,
                input_text=_mcp_probe_input(protocol_version),
                deny_network=True,
                stdin_exchange=pages.advance,
            )
            return result, pages

        try:
            result, pages = run_probe(MCP_PROTOCOL_VERSIONS[0])
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return [launch_failure], None
    try:
        messages = _mcp_probe_messages(result)
    except (ValueError, RecursionError) as exc:
        return [VerificationCase("mcp", f"stdio protocol:{name}", False, str(exc), "protocol")], None
    replies = _mcp_responses_by_id(messages)
    init_result = _lifecycle_result(replies)
    protocol_version = MCP_PROTOCOL_VERSIONS[0] if _valid_modern_mcp_discovery(init_result) else None
    # Negotiate legacy support only after a clean probe. A second launch
    # would replace the first process's timeout or failure in the receipt.
    if protocol_version is None and result.returncode == 0 and not result.timed_out:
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
                result, pages = run_probe(MCP_PROTOCOL_VERSIONS[1])
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                return [launch_failure], None
            try:
                messages = _mcp_probe_messages(result, session=True)
            except (ValueError, RecursionError) as exc:
                return [VerificationCase("mcp", f"stdio protocol:{name}", False, str(exc), "protocol")], None
        replies = _mcp_responses_by_id(messages)
        init_result = _lifecycle_result(replies)
        if _valid_legacy_mcp_initialization(init_result):
            assert init_result is not None
            protocol_version = str(init_result["protocolVersion"])
    return _project_capture(
        result,
        pages,
        messages,
        replies,
        init_result,
        protocol_version,
        name,
        skill_uri,
        origin,
    )


def _project_capture(
    result: ScannerProcessResult,
    pages: _McpDiscoveryPages,
    messages: list[dict[str, object]],
    replies: dict[int, dict[str, object]],
    init_result: dict[str, object] | None,
    protocol_version: str | None,
    name: str,
    skill_uri: str | None,
    origin: str | None,
) -> tuple[list[VerificationCase], RuntimeTrace]:
    capabilities = init_result.get("capabilities") if isinstance(init_result, dict) else None
    allowed_capabilities = {
        "tools",
        "resources",
        "prompts",
        "logging",
        "completions",
        "tasks",
        "extensions",
    }
    capability_names = (
        tuple(sorted(str(key) for key in capabilities if str(key) in allowed_capabilities))
        if isinstance(capabilities, dict)
        else ()
    )
    advertised_fields = set(capability_names) & set(_DISCOVERY_FIELDS)
    if "tasks" in pages.requests:
        advertised_fields.add("tasks")
    required_fields = advertised_fields or {"tools"}
    if "skills" in pages.requests:
        required_fields.add("skills")
    successful_fields = pages.completed_fields(replies, messages) if protocol_version else set()
    invalid_tools = False
    analyzer_unavailable = False
    if protocol_version and "tools" in required_fields | successful_fields:
        from .mcp_tool_schema import (
            SchemaAnalyzerUnavailableError,
            has_tool_schema,
            valid_tool_schemas,
        )

        tools = []
        for request_id in pages.requests["tools"]:
            page = replies.get(request_id, {}).get("result")
            if isinstance(page, dict) and isinstance(page.get("tools"), list):
                tools.extend(page["tools"])
        modern = protocol_version == MCP_PROTOCOL_VERSIONS[0]
        invalid_tools = not all(has_tool_schema(tool, modern=modern) for tool in tools)
        if "tools" in successful_fields:
            try:
                invalid_tools = invalid_tools or not valid_tool_schemas(tools)
            except SchemaAnalyzerUnavailableError:
                analyzer_unavailable = True
            if invalid_tools or analyzer_unavailable:
                successful_fields.remove("tools")
    clean_exit = result.returncode == 0 and not result.timed_out
    discovery_complete = clean_exit and not analyzer_unavailable and required_fields.issubset(successful_fields)
    incomplete_pages = any(
        page_result.get("nextCursor") is not None
        for field in required_fields - successful_fields
        for request_id in pages.requests[field]
        if (page_result := _complete_list_result(replies.get(request_id, {}), field, pages.protocol)) is not None
    )
    discovery_classification = "protocol"
    invalid_cache = sorted(
        f"{field}/list"
        for field in required_fields - successful_fields
        if protocol_version == MCP_PROTOCOL_VERSIONS[0]
        and any(
            isinstance(page := replies.get(i, {}).get("result"), dict)
            and page.get("resultType") == "complete"
            and not valid_list_cache(page)
            for i in pages.requests[field]
        )
    )
    invalid_lists = sorted(
        f"{field}/list"
        for field in (required_fields - successful_fields) & {"resources", "prompts"}
        if any(isinstance(replies.get(i, {}).get("result"), dict) for i in pages.requests[field])
    )
    if discovery_complete:
        discovery_classification = "read-only-probe"
        discovery_message = f"MCP discovery responses were observed for {', '.join(sorted(successful_fields))}"
        if "skills" in successful_fields and skill_uri is None:
            discovery_message += ". Skill discovery inspected metadata only"
    elif not clean_exit:
        discovery_classification = "runtime"
        discovery_message = "MCP discovery timed out" if result.timed_out else "MCP discovery process failed"
    elif analyzer_unavailable:
        discovery_classification = "unavailable"
        discovery_message = "Tool schema analyzer unavailable. Reinstall the scanner with its dependencies and retry."
    elif invalid_tools:
        discovery_message = (
            "Check tools/list tool schemas, descriptions and boolean hints for invalid fields or excessive complexity"
        )
    elif invalid_cache:
        discovery_message = (
            f"Check {', '.join(invalid_cache)} on every page. Set ttlMs to a nonnegative duration "
            "and cacheScope to public or private."
        )
    elif pages.unstable & required_fields:
        methods = ", ".join(f"{field}/list" for field in sorted(pages.unstable & required_fields))
        discovery_message = (
            f"Check {methods} for repeated identifiers, changed cache scope or a list change during discovery. "
            "Retry with a stable inventory."
        )
    elif "tasks" in required_fields - successful_fields:
        discovery_message = "Check tasks/list metadata, unique task identifiers and pagination on every page"
    elif incomplete_pages:
        discovery_message = "MCP discovery reported additional pages without a complete result"
    elif invalid_lists:
        discovery_message = (
            f"Check {', '.join(invalid_lists)} on every page. Each entry needs a name. "
            "Check resource URIs and sizes, prompt arguments and boolean required flags."
        )
    else:
        discovery_message = "MCP discovery did not return successful responses for the advertised surfaces"
    skill_requests = set(pages.requests.get("skills", ())) if "skills" in successful_fields else set()
    inventory = None
    if discovery_complete and "tools" in successful_fields:
        inventory = _tool_inventory(replies, pages.requests["tools"])
    summary = _mcp_trace_summary(
        messages,
        skill_requests,
        protocol_version,
        pages.requests["tools"][0],
        inventory,
    )
    side_effects = (
        "Probe requested read-only discovery and verification of the selected skill"
        if skill_uri is not None
        else "Probe used initialization and read-only discovery methods only"
    )
    if inventory and inventory[1]:
        counts = ", ".join(f"{label}: {count}" for label, count in sorted(inventory[1].items()))
        side_effects += f". Server hints ({counts}). No tools were called."
    # Count the bounded capture from this attempt, before escaping invalid diagnostic bytes.
    stdout_size = len(result.stdout_bytes) if result.stdout_bytes is not None else len(result.stdout.encode())
    stderr = result.stderr_bytes if result.stderr_bytes is not None else result.stderr.encode()
    stderr_digest = hashlib.sha256(stderr).hexdigest()
    redacted_stderr = f"[stderr redacted; {len(stderr)} bytes; sha256={stderr_digest}]"
    digest = hashlib.sha256(f"{summary}\n{stderr_digest}\n{discovery_complete}".encode())
    digest.update(f"\nstdio-capture.v1:{stdout_size}:{len(stderr)}".encode("ascii"))
    digest.update(f"\nstdio-exit.v1:{result.returncode}:{result.timed_out}".encode("ascii"))
    inventory_hash = None
    if inventory is not None:
        binding = json.dumps(["mcp-server-tools.v1", name, inventory[0]], separators=(",", ":"))
        inventory_hash = hashlib.sha256(binding.encode("ascii")).hexdigest()
        digest.update(inventory_hash.encode("ascii"))
    skill_status = None
    manifest_hash = None
    snapshot = None
    if skill_uri is not None:
        skill_status = "unavailable"
        if result.returncode == 0 and not result.timed_out:
            skill_status = pages.skill_integrity(replies)
        if skill_status == "verified" and pages.skill_request_id is not None:
            if "skills" not in successful_fields:
                skill_status = "unavailable"
            elif not agrees_with_catalog(replies, pages.requests["skills"], pages.skill_request_id):
                skill_status = "mismatch"
        verified_files = (
            sorted((file.uri, file.digest.lower(), file.size) for file in pages.skill_reads.values())
            if skill_status == "verified"
            else []
        )
        digest.update(json.dumps([name, skill_uri, skill_status, verified_files], ensure_ascii=True).encode("ascii"))
        if verified_files and discovery_complete and origin is not None:
            # The trace includes diagnostics and response order, which can change independently of the files.
            manifest = json.dumps(["mcp-skill-v1", name, skill_uri, verified_files], separators=(",", ":"))
            manifest_hash = hashlib.sha256(manifest.encode("ascii")).hexdigest()
            hints = pages.skill_cache(replies)
            if hints is None:
                digest.update(b"skill-cache-invalid")
            else:
                snapshot = SkillSnapshot(origin, manifest_hash, len(verified_files), *hints)
                digest.update(json.dumps(snapshot.to_payload(), sort_keys=True).encode("ascii"))
    trace = RuntimeTrace(
        component="mcp",
        name="stdio",
        # Any argument, including the executable path, can carry private data.
        command=(),
        returncode=result.returncode,
        stdout=summary,
        stderr=redacted_stderr,
        timed_out=result.timed_out,
        protocol_version=protocol_version if protocol_version in SUPPORTED_VERSIONS else None,
        transport="stdio",
        # Skill listing is an extension result, not a base MCP capability.
        capabilities=tuple(sorted(successful_fields & allowed_capabilities)) if discovery_complete else (),
        discovery_complete=discovery_complete,
        evidence_hash=digest.hexdigest(),
        skill_manifest_sha256=manifest_hash,
        skill_snapshot=snapshot,
        tool_inventory_sha256=inventory_hash,
        captured_stdout_bytes=stdout_size,
        captured_stderr_bytes=len(stderr),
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
            protocol_version in SUPPORTED_VERSIONS,
            f"MCP protocol {protocol_version} is supported"
            if protocol_version in SUPPORTED_VERSIONS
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
            discovery_classification,
        ),
        VerificationCase(
            "mcp",
            f"stdio side effects:{name}",
            True,
            side_effects,
            "read-only-probe",
        ),
    ]
    if skill_status is not None:
        messages_by_status = {
            "verified": "Skill files matched the declared manifest and frontmatter",
            "mismatch": "Compare the skill listing, requested manifest and file contents for changes",
            "dynamic": "Dynamic skill content has no immutable manifest to verify",
            "over-budget": "Declared skill files exceed the bounded verification budget",
            "unavailable": "The requested skill did not return a usable manifest within the probe limits",
        }
        cases.append(
            VerificationCase(
                "mcp",
                f"stdio skill integrity:{name}",
                skill_status == "verified",
                messages_by_status[skill_status],
                f"skill-{skill_status}",
            )
        )
        if manifest_hash is not None and snapshot is None:
            cases.append(
                VerificationCase(
                    "mcp",
                    f"stdio skill cache:{name}",
                    False,
                    "Return valid ttlMs and cacheScope on every resources/read response. Refetch before use.",
                    "skill-cache-invalid",
                )
            )
    return cases, trace
