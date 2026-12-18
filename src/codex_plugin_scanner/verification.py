"""Runtime verification engine for plugin readiness checks."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import time
import urllib.parse
from dataclasses import replace
from pathlib import Path

from .checks.manifest_support import safe_manifest_path
from .deepseek_harness_support import dsh_runtime_verify_message, validate_dsh_package
from .ecosystems.detect import detect_packages
from .ecosystems.registry import get_default_adapters
from .ecosystems.types import Ecosystem, PackageCandidate
from .marketplace_support import (
    extract_marketplace_source,
    load_marketplace_context,
    marketplace_label,
    validate_marketplace_path_requirements,
)
from .mcp_oauth_fields import https_metadata_url
from .mcp_oauth_metadata import probe_remote_authorization_metadata
from .mcp_registry_verification import verify_registry_manifest
from .mcp_remote_verification import check_mcp_http
from .mcp_skill_verification import verify_selected_skill
from .mcp_stdio_verification import probe_mcp_stdio_server
from .path_support import is_safe_relative_path, path_entry_exists, read_text_file_within_root
from .pinned_https import probe_pinned_https_response, resolve_host_addresses
from .repo_detect import discover_scan_targets
from .skill_frontmatter import parse_skill_metadata
from .trust_helpers import has_required_skill_frontmatter
from .verification_case import RuntimeTrace as RuntimeTrace
from .verification_case import VerificationCase
from .verification_case import VerificationResult as VerificationResult

MARKDOWN_LINK_RE = re.compile(r"\[[^]]+\]\(([^)]+)\)")
INTERFACE_REQUIRED_FIELDS = (
    "displayName",
    "shortDescription",
    "developerName",
    "category",
)
MAX_VALIDATED_HTTPS_ADDRESSES = 8


def build_verification_payload(result: VerificationResult) -> dict[str, object]:
    payload: dict[str, object] = {
        "verify_pass": result.verify_pass,
        "workspace": result.workspace,
        "scope": result.scope,
        "cases": [
            {
                "component": case.component,
                "name": case.name,
                "passed": case.passed,
                "message": case.message,
                "classification": case.classification,
            }
            for case in result.cases
        ],
        "traces": [
            {
                "component": trace.component,
                "name": trace.name,
                "command": list(trace.command),
                "returncode": trace.returncode,
                "stdout": trace.stdout,
                "stderr": trace.stderr,
                **(
                    {"capturedStdoutBytes": trace.captured_stdout_bytes}
                    if trace.captured_stdout_bytes is not None
                    else {}
                ),
                **(
                    {"capturedStderrBytes": trace.captured_stderr_bytes}
                    if trace.captured_stderr_bytes is not None
                    else {}
                ),
                "timed_out": trace.timed_out,
                "protocolVersion": trace.protocol_version,
                "transport": trace.transport,
                "capabilities": list(trace.capabilities),
                "evidenceHash": trace.evidence_hash,
                **({"skillManifestSha256": trace.skill_manifest_sha256} if trace.skill_manifest_sha256 else {}),
                **({"skillSnapshot": trace.skill_snapshot.to_payload()} if trace.skill_snapshot else {}),
                **({"toolInventorySha256": trace.tool_inventory_sha256} if trace.tool_inventory_sha256 else {}),
                "redacted": trace.redacted,
                "evidenceType": trace.evidence_type,
                **({"discoveryComplete": trace.discovery_complete} if trace.discovery_complete is not None else {}),
                **({"rateLimit": trace.remote_rate_limit.to_payload()} if trace.remote_rate_limit else {}),
                **({"authorizationMetadata": trace.authorization_metadata} if trace.authorization_metadata else {}),
            }
            for trace in result.traces
        ],
    }
    if result.scope == "repository":
        payload["repository"] = {
            "marketplaceFile": result.marketplace_file,
            "localPluginCount": len(result.plugin_results),
        }
        payload["plugins"] = [
            {
                "name": plugin.plugin_name,
                "workspace": plugin.workspace,
                "verify_pass": plugin.verify_pass,
            }
            for plugin in result.plugin_results
        ]
        payload["skippedTargets"] = [
            {
                "name": skipped.name,
                "reason": skipped.reason,
                "sourcePath": skipped.source_path,
            }
            for skipped in result.skipped_targets
        ]
    return payload


def _read_json(plugin_dir: Path, path: Path) -> dict[str, object] | list[object] | None:
    try:
        return json.loads(read_text_file_within_root(plugin_dir, path))
    except (json.JSONDecodeError, OSError, UnicodeError, ValueError):
        return None


def _is_safe_relative_asset(plugin_dir: Path, value: str) -> bool:
    return is_safe_relative_path(plugin_dir, value, require_prefix=True, require_exists=True)


def _check_manifest(plugin_dir: Path) -> list[VerificationCase]:
    manifest_path = plugin_dir / ".codex-plugin" / "plugin.json"
    if not manifest_path.exists():
        return [
            VerificationCase(
                "manifest",
                "plugin.json exists",
                False,
                ".codex-plugin/plugin.json is missing",
                "missing-manifest",
            )
        ]

    payload = _read_json(plugin_dir, manifest_path)
    if payload is None:
        return [
            VerificationCase(
                "manifest",
                "plugin.json parses",
                False,
                "Invalid .codex-plugin/plugin.json",
                "invalid-json",
            )
        ]
    if not isinstance(payload, dict):
        return [
            VerificationCase(
                "manifest",
                "plugin.json shape",
                False,
                ".codex-plugin/plugin.json must be an object",
                "schema",
            )
        ]

    cases = [
        VerificationCase("manifest", "plugin.json parses", True, ".codex-plugin/plugin.json is valid JSON"),
    ]
    missing_required = [
        field
        for field in ("name", "version", "description")
        if not isinstance(payload.get(field), str) or not payload.get(field)
    ]
    cases.append(
        VerificationCase(
            "manifest",
            "required fields",
            not missing_required,
            "All required manifest fields are present"
            if not missing_required
            else f"Missing required manifest fields: {', '.join(missing_required)}",
            "schema" if missing_required else "pass",
        )
    )

    interface = payload.get("interface")
    if interface is None:
        cases.append(
            VerificationCase(
                "manifest",
                "interface metadata",
                True,
                "interface metadata not declared",
                "optional",
            )
        )
        return cases

    if not isinstance(interface, dict):
        cases.append(
            VerificationCase(
                "manifest",
                "interface metadata",
                False,
                "interface must be an object",
                "schema",
            )
        )
        return cases

    missing_interface = [
        field
        for field in INTERFACE_REQUIRED_FIELDS
        if not isinstance(interface.get(field), str) or not interface.get(field)
    ]
    cases.append(
        VerificationCase(
            "manifest",
            "interface metadata",
            not missing_interface,
            "interface metadata is publishable"
            if not missing_interface
            else f"Missing interface fields: {', '.join(missing_interface)}",
            "schema" if missing_interface else "pass",
        )
    )

    capabilities = interface.get("capabilities")
    capabilities_valid = (
        isinstance(capabilities, list)
        and bool(capabilities)
        and all(isinstance(item, str) and item for item in capabilities)
    )
    cases.append(
        VerificationCase(
            "manifest",
            "capability enumeration",
            capabilities_valid,
            "Capabilities are declared for discovery"
            if capabilities_valid
            else "interface.capabilities must be a non-empty string array",
            "schema" if not capabilities_valid else "pass",
        )
    )

    asset_refs: list[str] = []
    for field in ("composerIcon", "logo"):
        value = interface.get(field)
        if isinstance(value, str) and value:
            asset_refs.append(value)
    screenshots = interface.get("screenshots")
    if isinstance(screenshots, list):
        asset_refs.extend(value for value in screenshots if isinstance(value, str) and value)
    missing_assets = [value for value in asset_refs if not _is_safe_relative_asset(plugin_dir, value)]
    cases.append(
        VerificationCase(
            "manifest",
            "interface assets",
            not missing_assets,
            "Declared interface assets resolve inside the plugin"
            if not missing_assets
            else f"Missing or unsafe interface assets: {', '.join(missing_assets)}",
            "asset-missing" if missing_assets else "pass",
        )
    )
    return cases


def _check_marketplace(plugin_dir: Path) -> list[VerificationCase]:
    try:
        context = load_marketplace_context(plugin_dir)
    except json.JSONDecodeError:
        return [
            VerificationCase(
                "marketplace",
                "marketplace manifest parses",
                False,
                "Invalid marketplace manifest",
                "invalid-json",
            )
        ]
    except ValueError:
        return [
            VerificationCase(
                "marketplace",
                "marketplace manifest shape",
                False,
                "Marketplace manifest must be a JSON object",
                "schema",
            )
        ]

    if context is None:
        return [
            VerificationCase(
                "marketplace",
                "marketplace optional",
                True,
                "No marketplace manifest present",
                "optional",
            )
        ]

    file_label = marketplace_label(context)
    compatibility_message = " (legacy compatibility mode)" if context.legacy else ""
    cases = [
        VerificationCase(
            "marketplace",
            "marketplace manifest parses",
            True,
            f"{file_label} is valid JSON{compatibility_message}",
            "compatibility" if context.legacy else "pass",
        )
    ]
    has_name = isinstance(context.payload.get("name"), str) and bool(context.payload.get("name"))
    cases.append(
        VerificationCase(
            "marketplace",
            "marketplace name",
            has_name,
            "Marketplace name is declared" if has_name else f'{file_label} must declare a string "name"',
            "schema" if not has_name else ("compatibility" if context.legacy else "pass"),
        )
    )

    plugins = context.payload.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        cases.append(
            VerificationCase(
                "marketplace",
                "plugins listed",
                False,
                "plugins array missing/empty",
                "schema",
            )
        )
        return cases

    cases.append(VerificationCase("marketplace", "plugins listed", True, "plugins found"))
    discovery_issues: list[str] = []
    policy_issues: list[str] = []
    for index, plugin in enumerate(plugins):
        if not isinstance(plugin, dict):
            discovery_issues.append(f"plugin[{index}] must be an object")
            continue
        if context.legacy:
            source_ref, _source_path = extract_marketplace_source(plugin)
            if not source_ref:
                discovery_issues.append(f"plugin[{index}] missing source")
        else:
            issue = validate_marketplace_path_requirements(context, plugin)
            if issue is not None:
                discovery_issues.append(f"plugin[{index}] {issue}")
        policy = plugin.get("policy")
        if not isinstance(policy, dict):
            policy_issues.append(f"plugin[{index}] missing policy object")
            continue
        if not isinstance(policy.get("installation"), str) or not policy.get("installation"):
            policy_issues.append(f"plugin[{index}] missing policy.installation")
        if not isinstance(policy.get("authentication"), str) or not policy.get("authentication"):
            policy_issues.append(f"plugin[{index}] missing policy.authentication")
        if not isinstance(plugin.get("category"), str) or not plugin.get("category"):
            policy_issues.append(f"plugin[{index}] missing category")

    cases.append(
        VerificationCase(
            "marketplace",
            "discovery simulation",
            not discovery_issues,
            "Marketplace entries are discoverable" if not discovery_issues else "; ".join(discovery_issues),
            "schema" if discovery_issues else ("compatibility" if context.legacy else "pass"),
        )
    )
    cases.append(
        VerificationCase(
            "marketplace",
            "policy metadata",
            not policy_issues,
            "Marketplace policy metadata is complete" if not policy_issues else "; ".join(policy_issues),
            "schema" if policy_issues else ("compatibility" if context.legacy else "pass"),
        )
    )
    return cases


def _is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return address.is_global and not address.is_multicast
    except ValueError:
        return False


def _validate_remote_url(
    url: str,
    *,
    resolve_dns: bool,
    deadline: float | None = None,
) -> tuple[urllib.parse.ParseResult, str | None, tuple[str, ...]]:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return urllib.parse.urlparse(""), "Remote MCP URL is malformed", ()
    if parsed.scheme != "https":
        return parsed, "Remote MCP URLs must use HTTPS", ()
    if parsed.username is not None or parsed.password is not None:
        return parsed, "Remote MCP URLs must not contain credentials", ()
    hostname = parsed.hostname
    if not hostname:
        return parsed, "Remote MCP URLs must include a hostname", ()
    try:
        port = parsed.port or 443
    except ValueError:
        return parsed, "Remote MCP URL contains an invalid port", ()

    if https_metadata_url(url.partition("#")[0]) is None:
        return parsed, "Remote MCP URL is malformed", ()
    normalized_host = hostname.rstrip(".").lower()
    if normalized_host == "localhost" or normalized_host.endswith((".localhost", ".local")):
        return parsed, "Remote MCP URL targets a local hostname", ()
    try:
        literal_address = ipaddress.ip_address(normalized_host)
    except ValueError:
        literal_address = None
    if literal_address is not None:
        if not _is_public_address(normalized_host):
            return parsed, "Remote MCP URL targets a non-public address", ()
        return parsed, None, (str(literal_address),)
    if not resolve_dns:
        return parsed, None, ()

    try:
        timeout_seconds = 3.0 if deadline is None else max(deadline - time.monotonic(), 0.0)
        addresses = set(resolve_host_addresses(hostname, port, timeout_seconds=timeout_seconds))
    except TimeoutError:
        return parsed, "Remote MCP hostname resolution timed out", ()
    except socket.gaierror:
        return parsed, "Remote MCP hostname could not be resolved", ()
    if not addresses or any(not _is_public_address(address) for address in addresses):
        return parsed, "Remote MCP hostname resolves to a non-public address", ()
    return parsed, None, tuple(sorted(addresses)[:MAX_VALIDATED_HTTPS_ADDRESSES])


def _probe_remote_authorization_metadata(
    endpoint: urllib.parse.ParseResult,
    addresses: tuple[str, ...],
    *,
    deadline: float,
    headers: tuple[tuple[str, str], ...],
) -> tuple[list[VerificationCase], dict[str, object]]:
    return probe_remote_authorization_metadata(
        endpoint, addresses, probe=probe_pinned_https_response, deadline=deadline, headers=headers
    )


def _check_mcp_http(
    remotes: list[object],
    *,
    online: bool,
    rate_limited_origins: set[tuple[str, int]] | None = None,
) -> tuple[list[VerificationCase], list[RuntimeTrace]]:
    return check_mcp_http(
        remotes,
        online=online,
        validate_url=_validate_remote_url,
        probe=probe_pinned_https_response,
        rate_limited_origins=rate_limited_origins,
    )


def _check_mcp_stdio(
    plugin_dir: Path,
    servers: dict[object, object],
    *,
    behavior: bool,
) -> tuple[list[VerificationCase], list[RuntimeTrace]]:
    cases: list[VerificationCase] = []
    traces: list[RuntimeTrace] = []
    for raw_name, server in servers.items():
        if not isinstance(raw_name, str):
            continue
        cmd = server.get("command") if isinstance(server, dict) else None
        if not cmd:
            continue
        if not behavior:
            cases.append(
                VerificationCase(
                    "mcp",
                    f"stdio execution:{raw_name}",
                    False,
                    (
                        "Skipped stdio command execution for safety; run verify with --behavior "
                        "to request a bounded probe."
                    ),
                    "safety-skip",
                )
            )
            continue
        probe_cases, trace = probe_mcp_stdio_server(plugin_dir, raw_name, server)
        cases.extend(probe_cases)
        if trace is not None:
            traces.append(trace)
    return cases, traces


def _check_mcp(
    plugin_dir: Path,
    *,
    online: bool,
    behavior: bool,
    rate_limited_origins: set[tuple[str, int]],
) -> tuple[list[VerificationCase], list[RuntimeTrace]]:
    mcp_config = plugin_dir / ".mcp.json"
    if not path_entry_exists(mcp_config):
        return [VerificationCase("mcp", ".mcp.json optional", True, ".mcp.json not present", "optional")], []

    payload = _read_json(plugin_dir, mcp_config)
    if payload is None:
        return [VerificationCase("mcp", ".mcp.json parses", False, "Invalid .mcp.json", "invalid-json")], []
    if not isinstance(payload, dict):
        return [VerificationCase("mcp", ".mcp.json shape", False, ".mcp.json must be an object", "schema")], []

    remotes = payload.get("remotes", [])
    servers = payload.get("mcpServers", {})
    cases = [VerificationCase("mcp", ".mcp.json parses", True, ".mcp.json is valid JSON")]
    if not isinstance(remotes, list):
        cases.append(VerificationCase("mcp", "remote list", False, "remotes must be an array", "schema"))
        remotes = []
    if not isinstance(servers, dict):
        cases.append(VerificationCase("mcp", "server registry", False, "mcpServers must be an object", "schema"))
        servers = {}
    remote_cases, remote_traces = _check_mcp_http(remotes, online=online, rate_limited_origins=rate_limited_origins)
    cases.extend(remote_cases)
    stdio_cases, traces = _check_mcp_stdio(plugin_dir, servers, behavior=behavior)
    cases.extend(stdio_cases)
    if len(cases) == 1:
        cases.append(VerificationCase("mcp", "mcp config", True, "No remote or stdio MCP surfaces declared"))
    return cases, [*remote_traces, *traces]


def _check_skills(plugin_dir: Path) -> list[VerificationCase]:
    manifest_path = plugin_dir / ".codex-plugin" / "plugin.json"
    manifest = _read_json(plugin_dir, manifest_path) if manifest_path.exists() else None
    if not isinstance(manifest, dict):
        return [
            VerificationCase(
                "skills",
                "skills optional",
                True,
                "Manifest unavailable; skills verification skipped",
                "optional",
            )
        ]
    skills_root = manifest.get("skills")
    if not isinstance(skills_root, str) or not skills_root:
        return [VerificationCase("skills", "skills optional", True, "No skills field declared", "optional")]
    if not safe_manifest_path(plugin_dir, skills_root):
        return [
            VerificationCase(
                "skills",
                "skills directory",
                False,
                'Skills path must start with "./", name a directory inside the plugin, and contain no ".."',
                "schema",
            )
        ]

    skills_dir = plugin_dir / skills_root
    if not skills_dir.exists():
        return [
            VerificationCase(
                "skills",
                "skills directory",
                False,
                "Declared skills directory not found",
                "missing-skill",
            )
        ]

    skill_files = sorted(skills_dir.rglob("SKILL.md"))
    if not skill_files:
        return [VerificationCase("skills", "skill manifests", False, "No SKILL.md found", "missing-skill")]

    frontmatter_issues: list[str] = []
    reference_issues: list[str] = []
    for index, skill_file in enumerate(skill_files, 1):
        label = f"manifest {index}"
        try:
            content = read_text_file_within_root(plugin_dir, skill_file)
        except (OSError, UnicodeError):
            frontmatter_issues.append(f"{label} unreadable")
            continue
        fields = parse_skill_metadata(content, verify=True)
        if fields is None or not has_required_skill_frontmatter(fields):
            frontmatter_issues.append(f"{label} needs valid YAML with one nonempty name and description")
        for link, match in enumerate(MARKDOWN_LINK_RE.finditer(content), 1):
            target = match.group(1).strip()
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            try:
                candidate = (skill_file.parent / target).resolve()
                candidate.relative_to(plugin_dir.resolve())
                if candidate.exists():
                    continue
            except (OSError, RuntimeError, ValueError):
                reference_issues.append(f"{label}, link {link} is invalid or outside the plugin")
                continue
            reference_issues.append(f"{label}, link {link} is missing")

    return [
        VerificationCase(
            "skills",
            "skill manifests",
            True,
            f"{len(skill_files)} skill manifest(s) found",
        ),
        VerificationCase(
            "skills",
            "skill frontmatter",
            not frontmatter_issues,
            "All skill manifests contain frontmatter" if not frontmatter_issues else "; ".join(frontmatter_issues),
            "frontmatter" if frontmatter_issues else "pass",
        ),
        VerificationCase(
            "skills",
            "skill references",
            not reference_issues,
            "Skill references resolve within the plugin" if not reference_issues else "; ".join(reference_issues),
            "reference" if reference_issues else "pass",
        ),
    ]


def _check_apps(plugin_dir: Path) -> list[VerificationCase]:
    app_config = plugin_dir / ".app.json"
    if not app_config.exists():
        return [VerificationCase("apps", "apps optional", True, ".app.json not present", "optional")]
    payload = _read_json(plugin_dir, app_config)
    if payload is None:
        return [VerificationCase("apps", ".app.json parses", False, "Invalid .app.json", "invalid-json")]
    if not isinstance(payload, dict):
        return [VerificationCase("apps", ".app.json shape", False, ".app.json must be an object", "schema")]

    apps = payload.get("apps")
    if apps is None:
        return [VerificationCase("apps", ".app.json parses", True, ".app.json valid")]
    if not isinstance(apps, list):
        return [VerificationCase("apps", "apps registry", False, ".app.json apps must be an array", "schema")]
    invalid_entries = [
        str(index)
        for index, entry in enumerate(apps)
        if not isinstance(entry, dict)
        or not isinstance(entry.get("name"), str)
        or not entry.get("name")
        or not any(isinstance(entry.get(field), str) and entry.get(field) for field in ("command", "url"))
    ]
    return [
        VerificationCase("apps", ".app.json parses", True, ".app.json valid"),
        VerificationCase(
            "apps",
            "apps registry",
            not invalid_entries,
            "App entries are valid" if not invalid_entries else f"Invalid app entries: {', '.join(invalid_entries)}",
            "schema" if invalid_entries else "pass",
        ),
    ]


def _check_assets(plugin_dir: Path) -> list[VerificationCase]:
    assets = plugin_dir / "assets"
    if not assets.exists():
        return [VerificationCase("assets", "assets optional", True, "assets directory not present", "optional")]
    zero = [path.name for path in assets.rglob("*") if path.is_file() and path.stat().st_size == 0]
    return [
        VerificationCase(
            "assets",
            "asset size",
            not zero,
            "asset files are non-empty" if not zero else f"Zero-byte assets: {', '.join(zero)}",
            "zero-byte" if zero else "pass",
        )
    ]


def _verify_single_plugin(
    plugin_dir: Path, *, online: bool, behavior: bool, rate_limited_origins: set[tuple[str, int]]
) -> VerificationResult:
    resolved = plugin_dir.resolve()
    mcp_cases, traces = _check_mcp(
        resolved, online=online, behavior=behavior, rate_limited_origins=rate_limited_origins
    )
    cases: list[VerificationCase] = [
        *_check_manifest(resolved),
        *_check_marketplace(resolved),
        *mcp_cases,
        *_check_skills(resolved),
        *_check_apps(resolved),
        *_check_assets(resolved),
    ]
    return VerificationResult(
        verify_pass=all(case.passed for case in cases),
        cases=tuple(cases),
        workspace=str(resolved),
        traces=tuple(traces),
        scope="plugin",
    )


def _verify_deepseek_harness_candidate(candidate: PackageCandidate) -> VerificationResult:
    plugin_dir = candidate.root_path.resolve()
    adapter = next(item for item in get_default_adapters() if item.ecosystem_id == Ecosystem.DEEPSEEK_HARNESS)
    package = adapter.parse(candidate)
    validation = validate_dsh_package(package)
    cases = [
        VerificationCase(
            "manifest",
            "package.json metadata",
            validation.metadata_ok,
            "Native DSH package metadata is valid"
            if validation.metadata_ok
            else "package.json requires a name and semantic version",
            "schema" if not validation.metadata_ok else "pass",
        ),
        VerificationCase(
            "manifest",
            "dsh.bundle declaration",
            validation.bundle_ok,
            "Native DSH bundle is declared" if validation.bundle_ok else "dsh.bundle must be a non-empty object",
            "schema" if not validation.bundle_ok else "pass",
        ),
        VerificationCase(
            "assets",
            "bundle patch path",
            validation.patch_ok,
            "Bundle patch path is a safe regular file"
            if validation.patch_ok
            else "dsh.bundle.patch is missing, unsafe, or not a regular file",
            "path" if not validation.patch_ok else "pass",
        ),
        VerificationCase(
            "runtime",
            "Cordis apply(ctx) export",
            validation.runtime_ok,
            dsh_runtime_verify_message(validation),
            "runtime" if not validation.runtime_ok else "pass",
        ),
    ]
    return VerificationResult(
        verify_pass=all(case.passed for case in cases),
        cases=tuple(cases),
        workspace=str(plugin_dir.resolve()),
        scope="plugin",
        plugin_name=package.name,
    )


def _verify_deepseek_harness(
    plugin_dir: Path, candidates: tuple[PackageCandidate, ...] | list[PackageCandidate]
) -> VerificationResult:
    plugin_results = tuple(_verify_deepseek_harness_candidate(candidate) for candidate in candidates)
    if len(plugin_results) == 1 and candidates[0].root_path.resolve() == plugin_dir.resolve():
        return plugin_results[0]
    cases = tuple(
        case
        for result in plugin_results
        for case in _prefixed_cases(result.plugin_name or Path(result.workspace).name, result.cases)
    )
    return VerificationResult(
        verify_pass=bool(plugin_results) and all(result.verify_pass for result in plugin_results),
        cases=cases,
        workspace=str(plugin_dir.resolve()),
        scope="repository",
        plugin_results=plugin_results,
    )


def _prefixed_cases(plugin_name: str, cases: tuple[VerificationCase, ...]) -> tuple[VerificationCase, ...]:
    return tuple(
        VerificationCase(
            component=case.component,
            name=f"{plugin_name} · {case.name}",
            passed=case.passed,
            message=case.message,
            classification=case.classification,
        )
        for case in cases
    )


def _prefixed_traces(plugin_name: str, traces: tuple[RuntimeTrace, ...], source_path: str) -> tuple[RuntimeTrace, ...]:
    # Marketplace plugins can share both a display name and a server key.
    def scoped_digest(digest: str | None) -> str | None:
        if not digest:
            return None
        binding = json.dumps([source_path, plugin_name, digest], separators=(",", ":"))
        return hashlib.sha256(binding.encode()).hexdigest()

    return tuple(
        replace(
            trace,
            name=f"{plugin_name} · {trace.name}",
            tool_inventory_sha256=scoped_digest(trace.tool_inventory_sha256),
        )
        for trace in traces
    )


def _verify_repository(repo_root: Path, *, online: bool, behavior: bool) -> VerificationResult:
    discovery = discover_scan_targets(repo_root)
    marketplace_cases = tuple(_check_marketplace(repo_root))
    rate_limited_origins: set[tuple[str, int]] = set()
    plugin_results = tuple(
        replace(
            _verify_single_plugin(
                target.plugin_dir, online=online, behavior=behavior, rate_limited_origins=rate_limited_origins
            ),
            plugin_name=target.name,
        )
        for target in discovery.local_plugins
    )
    prefixed_plugin_cases = tuple(
        case
        for plugin_result in plugin_results
        for case in _prefixed_cases(plugin_result.plugin_name or "plugin", plugin_result.cases)
    )
    prefixed_plugin_traces = tuple(
        trace
        for target, plugin_result in zip(discovery.local_plugins, plugin_results, strict=True)
        for trace in _prefixed_traces(target.name, plugin_result.traces, Path(target.source_path).as_posix())
    )
    cases = marketplace_cases + prefixed_plugin_cases
    verify_pass = all(case.passed for case in cases) and bool(plugin_results)
    return VerificationResult(
        verify_pass=verify_pass,
        cases=cases,
        workspace=str(repo_root),
        traces=prefixed_plugin_traces,
        scope="repository",
        plugin_results=plugin_results,
        skipped_targets=discovery.skipped_targets,
        marketplace_file=str(discovery.marketplace_file) if discovery.marketplace_file else None,
    )


def verify_mcp_skill(
    plugin_dir: Path,
    server_name: str,
    skill_uri: str,
    *,
    expected_manifest: str | None = None,
    expected_origin: str | None = None,
) -> VerificationResult:
    """Check one explicitly selected skill without contacting other configured servers."""
    payload = _read_json(plugin_dir, plugin_dir / ".mcp.json")
    return verify_selected_skill(plugin_dir, payload, server_name, skill_uri, expected_manifest, expected_origin)


def verify_plugin(plugin_dir: str | Path, *, online: bool = False, behavior: bool = False) -> VerificationResult:
    resolved = Path(plugin_dir).resolve()
    dsh_candidates = detect_packages(resolved, Ecosystem.DEEPSEEK_HARNESS)
    if dsh_candidates:
        return _verify_deepseek_harness(resolved, dsh_candidates)
    discovery = discover_scan_targets(resolved)
    if discovery.scope == "repository":
        return _verify_repository(resolved, online=online, behavior=behavior)
    if not path_entry_exists(resolved / ".codex-plugin/plugin.json"):
        registry_result = verify_registry_manifest(resolved, online=online, behavior=behavior)
        if registry_result is not None:
            return registry_result
    return _verify_single_plugin(resolved, online=online, behavior=behavior, rate_limited_origins=set())


def build_doctor_report(plugin_dir: str | Path, component: str) -> dict[str, object]:
    resolved = Path(plugin_dir).resolve()
    verify = verify_plugin(resolved, online=False)
    component_cases = [
        {
            "name": case.name,
            "passed": case.passed,
            "message": case.message,
            "classification": case.classification,
        }
        for case in verify.cases
        if component == "all" or case.component == component
    ]
    filtered_traces = [trace for trace in verify.traces if component in {"all", "mcp"} or trace.component == component]
    trace_entries = [
        {
            "name": trace.name,
            "command": list(trace.command),
            "returncode": trace.returncode,
            "stdout": trace.stdout,
            "stderr": trace.stderr,
            "timed_out": trace.timed_out,
            "protocolVersion": trace.protocol_version,
            "transport": trace.transport,
            "capabilities": list(trace.capabilities),
            "evidenceHash": trace.evidence_hash,
            "redacted": trace.redacted,
        }
        for trace in filtered_traces
    ]
    stdout_log = "\n\n".join(
        f"[{trace.name}]\n$ {' '.join(trace.command)}\n{trace.stdout}".rstrip()
        for trace in filtered_traces
        if trace.stdout
    )
    stderr_log = "\n\n".join(
        f"[{trace.name}]\n$ {' '.join(trace.command)}\n{trace.stderr}".rstrip()
        for trace in filtered_traces
        if trace.stderr
    )
    timeout_names = [trace.name for trace in filtered_traces if trace.timed_out]
    return {
        "plugin_dir": str(resolved),
        "component": component,
        "verify_pass": verify.verify_pass,
        "workspace": verify.workspace,
        "cases": component_cases,
        "runtime_traces": trace_entries,
        "stdout_log": f"{stdout_log}\n" if stdout_log else "",
        "stderr_log": f"{stderr_log}\n" if stderr_log else "",
        "timeout_markers": "none\n" if not timeout_names else "\n".join(timeout_names) + "\n",
    }
