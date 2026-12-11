"""Runtime verification engine for plugin readiness checks."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, replace
from pathlib import Path

from .checks.manifest_support import safe_manifest_path
from .deepseek_harness_support import dsh_runtime_verify_message, validate_dsh_package
from .ecosystems.detect import detect_packages
from .ecosystems.registry import get_default_adapters
from .ecosystems.types import Ecosystem, PackageCandidate
from .integrations.scanner_subprocess import run_bounded_scanner_process, scrubbed_scanner_env
from .marketplace_support import (
    extract_marketplace_source,
    load_marketplace_context,
    marketplace_label,
    validate_marketplace_path_requirements,
)
from .mcp_oauth_metadata import advertised_bearer_methods, advertised_scope_count, https_metadata_url
from .models import ScanSkipTarget
from .path_support import is_safe_relative_path, path_entry_exists, read_text_file_within_root
from .pinned_https import PinnedHTTPSResponse, probe_pinned_https_response, resolve_host_addresses
from .repo_detect import discover_scan_targets

MARKDOWN_LINK_RE = re.compile(r"\[[^]]+\]\(([^)]+)\)")
INTERFACE_REQUIRED_FIELDS = (
    "displayName",
    "shortDescription",
    "developerName",
    "category",
)
MAX_VALIDATED_HTTPS_ADDRESSES = 8
MCP_PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25")
MCP_BEHAVIOR_TIMEOUT_SECONDS = 5.0
MCP_REMOTE_TIMEOUT_SECONDS = 3.0
MCP_REMOTE_METADATA_MAX_BODY_BYTES = 32 * 1024
MCP_BEHAVIOR_METHODS = ("tools/list", "resources/list", "prompts/list")


@dataclass(frozen=True, slots=True)
class VerificationCase:
    component: str
    name: str
    passed: bool
    message: str
    classification: str = "pass"


@dataclass(frozen=True, slots=True)
class RuntimeTrace:
    component: str
    name: str
    command: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    protocol_version: str | None = None
    transport: str | None = None
    capabilities: tuple[str, ...] = ()
    evidence_hash: str | None = None
    redacted: bool = True
    evidence_type: str = "behavior"


@dataclass(frozen=True, slots=True)
class VerificationResult:
    verify_pass: bool
    cases: tuple[VerificationCase, ...]
    workspace: str
    traces: tuple[RuntimeTrace, ...] = ()
    scope: str = "plugin"
    plugin_name: str | None = None
    plugin_results: tuple[VerificationResult, ...] = ()
    skipped_targets: tuple[ScanSkipTarget, ...] = ()
    marketplace_file: str | None = None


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
                "timed_out": trace.timed_out,
                "protocolVersion": trace.protocol_version,
                "transport": trace.transport,
                "capabilities": list(trace.capabilities),
                "evidenceHash": trace.evidence_hash,
                "redacted": trace.redacted,
                "evidenceType": trace.evidence_type,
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


def _display_remote_url(parsed: urllib.parse.ParseResult) -> str:
    hostname = parsed.hostname or "invalid-host"
    if ":" in hostname:
        hostname = f"[{hostname}]"
    try:
        port = f":{parsed.port}" if parsed.port is not None else ""
    except ValueError:
        port = ""
    return urllib.parse.urlunparse((parsed.scheme, f"{hostname}{port}", parsed.path, "", "", ""))


def _is_public_address(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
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

    normalized_host = hostname.rstrip(".").lower()
    if normalized_host == "localhost" or normalized_host.endswith((".localhost", ".local")):
        return parsed, "Remote MCP URL targets a local hostname", ()
    try:
        literal_address = ipaddress.ip_address(normalized_host)
    except ValueError:
        literal_address = None
    if literal_address is not None:
        if not literal_address.is_global:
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


def _remote_probe_trace(
    *,
    display_url: str,
    status: int,
    auth_required: bool,
    details: dict[str, object] | None = None,
) -> RuntimeTrace:
    """Record bounded reachability without presenting it as local behavior or credentialed access."""
    payload: dict[str, object] = {"authRequired": auth_required, "status": status}
    if details:
        payload["authorization"] = details
    summary = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    )
    evidence_hash = hashlib.sha256(f"{display_url}\n{summary}".encode()).hexdigest()
    return RuntimeTrace(
        component="mcp",
        name="remote",
        command=(),
        returncode=status,
        stdout=summary,
        stderr="[remote probe response redacted]",
        transport="streamable-http",
        evidence_hash=evidence_hash,
        evidence_type="remote",
    )


def _metadata_url_from_challenge(headers: tuple[tuple[str, str], ...]) -> str | None:
    for name, value in headers:
        if name != "www-authenticate":
            continue
        index = 0
        while index < len(value):
            while index < len(value) and value[index] in " ,\t":
                index += 1
            name_start = index
            while index < len(value) and value[index] not in "=,":
                index += 1
            parameter_name = value[name_start:index].strip().split()[-1].lower() if index > name_start else ""
            if index >= len(value) or value[index] != "=":
                while index < len(value) and value[index] != ",":
                    index += 1
                continue
            index += 1
            while index < len(value) and value[index] in " \t":
                index += 1
            if index < len(value) and value[index] == '"':
                index += 1
                characters: list[str] = []
                escaped = False
                while index < len(value):
                    character = value[index]
                    index += 1
                    if escaped:
                        characters.append(character)
                        escaped = False
                    elif character == "\\":
                        escaped = True
                    elif character == '"':
                        break
                    else:
                        characters.append(character)
                parameter_value = "".join(characters)
            else:
                value_start = index
                while index < len(value) and value[index] != ",":
                    index += 1
                parameter_value = value[value_start:index].strip().split()[0] if index > value_start else ""
            if parameter_name == "resource_metadata" and parameter_value:
                return parameter_value
    return None


def _same_remote_origin(left: urllib.parse.ParseResult, right: urllib.parse.ParseResult) -> bool:
    try:
        left_port = left.port or 443
        right_port = right.port or 443
    except ValueError:
        return False
    return (left.hostname or "").rstrip(".").lower() == (right.hostname or "").rstrip(
        "."
    ).lower() and left_port == right_port


def _well_known_paths(issuer: urllib.parse.ParseResult, *, authorization_server: bool) -> tuple[str, ...]:
    path = (issuer.path + (f";{issuer.params}" if issuer.params else "")).rstrip("/")
    if authorization_server:
        if not path:
            return ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration")
        return (
            f"/.well-known/oauth-authorization-server{path}",
            f"/.well-known/openid-configuration{path}",
            f"{path}/.well-known/openid-configuration",
        )
    return (
        f"/.well-known/oauth-protected-resource{path}" if path else "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource",
    )


def _same_origin_url(parsed: urllib.parse.ParseResult, path: str) -> urllib.parse.ParseResult:
    return parsed._replace(path=path, params="", query="", fragment="")


def _metadata_media_types(response: PinnedHTTPSResponse) -> list[str]:
    return [
        value.partition(";")[0].strip().lower() for name, value in response.headers if name.lower() == "content-type"
    ]


def _metadata_document(response: PinnedHTTPSResponse) -> dict[str, object] | None:
    if response.body_truncated or not response.body_complete:
        return None
    if _metadata_media_types(response) != ["application/json"]:
        return None
    try:
        payload = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _probe_authorization_server_metadata(
    protected_resource: urllib.parse.ParseResult,
    addresses: tuple[str, ...],
    authorization_server: urllib.parse.ParseResult,
    authorization_server_identifier: str,
    *,
    deadline: float,
) -> tuple[list[VerificationCase], dict[str, object]]:
    cases: list[VerificationCase] = []
    details: dict[str, object] = {
        "authorizationServerSameOrigin": _same_remote_origin(protected_resource, authorization_server),
        "issuerMatched": False,
        "pkceS256": False,
        "status": "unverified",
    }
    if not _same_remote_origin(protected_resource, authorization_server):
        cases.append(
            VerificationCase(
                "mcp",
                "authorization server metadata",
                True,
                (
                    "Authorization server metadata is on a different origin and was not fetched "
                    "without explicit authorization"
                ),
                "unverified-authorization-metadata",
            )
        )
        return cases, details
    auth_addresses = addresses
    for path in _well_known_paths(authorization_server, authorization_server=True):
        if time.monotonic() >= deadline:
            break
        candidate = _same_origin_url(authorization_server, path)
        try:
            response = probe_pinned_https_response(
                candidate,
                auth_addresses,
                timeout_seconds=max(deadline - time.monotonic(), 0.001),
                max_body_bytes=MCP_REMOTE_METADATA_MAX_BODY_BYTES,
            )
        except Exception:
            continue
        if response.status != 200:
            continue
        document = _metadata_document(response)
        if document is None:
            continue
        issuer = document.get("issuer")
        details["issuerMatched"] = isinstance(issuer, str) and issuer == authorization_server_identifier
        pkce_methods = document.get("code_challenge_methods_supported")
        details["pkceS256"] = (
            isinstance(pkce_methods, list)
            and all(isinstance(item, str) for item in pkce_methods)
            and "S256" in pkce_methods
        )
        details["authorizationEndpointHttps"] = https_metadata_url(document.get("authorization_endpoint")) is not None
        details["tokenEndpointHttps"] = https_metadata_url(document.get("token_endpoint")) is not None
        response_types = document.get("response_types_supported")
        grant_types = document.get("grant_types_supported", ["authorization_code"])
        valid_grant_types = isinstance(grant_types, list) and all(isinstance(item, str) for item in grant_types)
        client_credentials = valid_grant_types and "client_credentials" in grant_types
        details["clientCredentialsAdvertised"] = client_credentials
        details["authorizationCodeAdvertised"] = (
            isinstance(response_types, list)
            and all(isinstance(item, str) for item in response_types)
            and "code" in response_types
            and valid_grant_types
            and "authorization_code" in grant_types
        )
        scope_error = None
        try:
            scope_count = advertised_scope_count(document)
        except ValueError as exc:
            scope_error = str(exc)
        else:
            if scope_count is not None:
                details["authorizationScopeCount"] = scope_count
        failure: tuple[str, str] | None = None
        if not details["issuerMatched"]:
            failure = ("Authorization server issuer does not match the discovered issuer", "issuer-mismatch")
        elif scope_error:
            failure = (scope_error, "authorization-metadata")
        elif not details["tokenEndpointHttps"]:
            failure = (
                "Authorization server metadata must advertise a valid HTTPS token endpoint",
                "authorization-metadata",
            )
        elif client_credentials and "authorization_code" not in grant_types:
            cases.append(
                VerificationCase(
                    "mcp",
                    "authorization server metadata",
                    True,
                    "Client credentials were advertised; credentialed access is unverified",
                    "unverified-authorization-metadata",
                )
            )
            return cases, details
        elif not details["pkceS256"]:
            failure = ("Authorization server metadata does not advertise S256 PKCE", "pkce-required")
        elif not details["authorizationEndpointHttps"]:
            failure = (
                "Authorization server metadata must advertise a valid HTTPS authorization endpoint",
                "authorization-metadata",
            )
        elif not details["authorizationCodeAdvertised"]:
            failure = (
                "Authorization server metadata does not advertise the authorization code flow",
                "authorization-metadata",
            )
        if failure is not None:
            message, classification = failure
            cases.append(VerificationCase("mcp", "authorization server metadata", False, message, classification))
            details["status"] = "invalid"
            return cases, details
        cases.append(
            VerificationCase(
                "mcp",
                "authorization server metadata",
                True,
                "Authorization server issuer, HTTPS endpoints, and authorization code with S256 PKCE advertised",
                "authorization-metadata",
            )
        )
        details["status"] = "verified"
        return cases, details
    cases.append(
        VerificationCase(
            "mcp",
            "authorization server metadata",
            False,
            "Authorization server metadata was unavailable or invalid",
            "authorization-metadata",
        )
    )
    details["status"] = "unavailable"
    return cases, details


def _probe_remote_authorization_metadata(
    endpoint: urllib.parse.ParseResult,
    addresses: tuple[str, ...],
    *,
    deadline: float,
    headers: tuple[tuple[str, str], ...],
) -> tuple[list[VerificationCase], dict[str, object]]:
    metadata_url = _metadata_url_from_challenge(headers)
    candidates: list[urllib.parse.ParseResult] = []
    if metadata_url:
        candidate = https_metadata_url(metadata_url)
        if candidate is None or not _same_remote_origin(endpoint, candidate):
            return [
                VerificationCase(
                    "mcp",
                    "remote auth metadata",
                    False,
                    "WWW-Authenticate metadata URL is not a same-origin HTTPS URL",
                    "unsafe-authorization-metadata",
                )
            ], {"metadataStatus": "unsafe"}
        candidates.append(candidate)
    elif endpoint.query:
        # Deriving a different path must not forward a query from the configured endpoint.
        return [
            VerificationCase(
                "mcp",
                "remote auth metadata",
                True,
                "A query-specific endpoint did not advertise a metadata URL; OAuth compatibility is unverified",
                "unverified-authorization-metadata",
            )
        ], {"metadataStatus": "not-probed"}
    else:
        candidates.extend(
            _same_origin_url(endpoint, path) for path in _well_known_paths(endpoint, authorization_server=False)
        )
    invalid_document = False
    for candidate in candidates:
        if time.monotonic() >= deadline:
            break
        try:
            response = probe_pinned_https_response(
                candidate,
                addresses,
                timeout_seconds=max(deadline - time.monotonic(), 0.001),
                max_body_bytes=MCP_REMOTE_METADATA_MAX_BODY_BYTES,
            )
        except Exception:
            continue
        if response.status != 200:
            continue
        document = _metadata_document(response)
        if document is None:
            if metadata_url is not None or "application/json" in _metadata_media_types(response):
                invalid_document = True
            continue
        resource = document.get("resource")
        if not isinstance(resource, str) or resource != endpoint.geturl():
            return [
                VerificationCase(
                    "mcp",
                    "remote auth metadata",
                    False,
                    "Protected resource metadata does not identify this endpoint",
                    "authorization-metadata",
                )
            ], {"metadataStatus": "invalid"}
        authorization_servers = document.get("authorization_servers")
        if not isinstance(authorization_servers, list) or not authorization_servers:
            return [
                VerificationCase(
                    "mcp",
                    "remote auth metadata",
                    False,
                    "Protected resource metadata did not declare an authorization server",
                    "authorization-metadata",
                )
            ], {"metadataStatus": "invalid"}
        parsed_servers: list[tuple[str, urllib.parse.ParseResult]] = []
        for raw_server in authorization_servers:
            server = https_metadata_url(raw_server, allow_query=False)
            if server is None:
                break
            parsed_servers.append((raw_server, server))
        if len(parsed_servers) != len(authorization_servers):
            return [
                VerificationCase(
                    "mcp",
                    "remote auth metadata",
                    False,
                    "Protected resource metadata declared an invalid HTTPS authorization server issuer",
                    "authorization-metadata",
                )
            ], {"metadataStatus": "invalid"}
        metadata_details: dict[str, object] = {
            "metadataStatus": "verified",
            "authorizationServerCount": len(parsed_servers),
            "authorizationServerSameOrigin": _same_remote_origin(endpoint, parsed_servers[0][1]),
        }
        try:
            bearer_methods = advertised_bearer_methods(document)
            scope_count = advertised_scope_count(document)
        except ValueError as exc:
            return [VerificationCase("mcp", "remote auth metadata", False, str(exc), "authorization-metadata")], {
                "metadataStatus": "invalid"
            }
        if bearer_methods is not None:
            metadata_details["bearerHeaderAdvertised"] = "header" in bearer_methods
            metadata_details["bearerQueryAdvertised"] = "query" in bearer_methods
            if "header" not in bearer_methods:
                metadata_details["metadataStatus"] = "invalid"
                return [
                    VerificationCase(
                        "mcp",
                        "remote auth metadata",
                        False,
                        "Protected resource metadata excludes the Authorization header bearer method",
                        "authorization-metadata",
                    )
                ], metadata_details
        if scope_count is not None:
            metadata_details["resourceScopeCount"] = scope_count
        authorization_server_identifier, authorization_server = parsed_servers[0]
        auth_cases, auth_details = _probe_authorization_server_metadata(
            endpoint,
            addresses,
            authorization_server,
            authorization_server_identifier,
            deadline=deadline,
        )
        metadata_details.update(auth_details)
        return [
            VerificationCase(
                "mcp",
                "remote auth metadata",
                True,
                "Protected resource metadata declared an HTTPS authorization server",
                "authorization-metadata",
            ),
            *auth_cases,
        ], metadata_details
    if invalid_document:
        return [
            VerificationCase(
                "mcp",
                "remote auth metadata",
                False,
                "Protected resource metadata was not a complete JSON document",
                "authorization-metadata",
            )
        ], {"metadataStatus": "invalid"}
    return [
        VerificationCase(
            "mcp",
            "remote auth metadata",
            True,
            "Protected resource metadata was unavailable; OAuth compatibility is unverified",
            "unverified-authorization-metadata",
        )
    ], {"metadataStatus": "missing"}


def _check_mcp_http(
    remotes: list[object],
    *,
    online: bool,
) -> tuple[list[VerificationCase], list[RuntimeTrace]]:
    cases: list[VerificationCase] = []
    traces: list[RuntimeTrace] = []
    for remote in remotes:
        if not isinstance(remote, dict):
            continue
        url = str(remote.get("url", ""))
        if not url:
            continue
        deadline = time.monotonic() + MCP_REMOTE_TIMEOUT_SECONDS if online else None
        parsed, validation_error, addresses = _validate_remote_url(url, resolve_dns=online, deadline=deadline)
        display_url = _display_remote_url(parsed)
        if validation_error is not None:
            cases.append(VerificationCase("mcp", "remote destination", False, validation_error, "unsafe-destination"))
            continue
        if online:
            try:
                timeout_seconds = max((deadline or time.monotonic()) - time.monotonic(), 0.001)
                challenge = probe_pinned_https_response(
                    parsed,
                    addresses,
                    timeout_seconds=timeout_seconds,
                    max_body_bytes=0,
                )
                status = challenge.status
                if status in (401, 403):
                    authorization_details: dict[str, object] = {"metadataStatus": "not-probed"}
                    try:
                        metadata_cases, authorization_details = _probe_remote_authorization_metadata(
                            parsed,
                            addresses,
                            deadline=deadline or time.monotonic(),
                            headers=challenge.headers,
                        )
                        cases.extend(metadata_cases)
                    except Exception:
                        cases.append(
                            VerificationCase(
                                "mcp",
                                "remote auth metadata",
                                False,
                                f"Authorization metadata probe failed for {display_url}",
                                "authorization-metadata",
                            )
                        )
                        authorization_details = {"metadataStatus": "probe-failed"}
                    traces.append(
                        _remote_probe_trace(
                            display_url=display_url,
                            status=status,
                            auth_required=True,
                            details=authorization_details,
                        )
                    )
                    cases.append(
                        VerificationCase(
                            "mcp",
                            "remote auth",
                            True,
                            f"Auth required for {display_url}",
                            "auth-required",
                        )
                    )
                elif 200 <= status < 300:
                    traces.append(
                        _remote_probe_trace(
                            display_url=display_url,
                            status=status,
                            auth_required=False,
                        )
                    )
                    cases.append(VerificationCase("mcp", "remote reachability", True, f"Reachable: {display_url}"))
                elif 300 <= status < 400:
                    cases.append(
                        VerificationCase(
                            "mcp",
                            "remote reachability",
                            False,
                            f"Redirect refused for {display_url}",
                            "unsafe-redirect",
                        )
                    )
                else:
                    cases.append(
                        VerificationCase(
                            "mcp",
                            "remote reachability",
                            False,
                            f"HTTP {status} for {display_url}",
                            "transport",
                        )
                    )
            except Exception as exc:
                cases.append(
                    VerificationCase(
                        "mcp",
                        "remote reachability",
                        False,
                        f"Transport failure for {display_url}: {exc}",
                        "transport",
                    )
                )
        else:
            cases.append(
                VerificationCase(
                    "mcp",
                    "remote reachability",
                    True,
                    f"Offline mode skipped: {display_url}",
                    "offline-skip",
                )
            )
    return cases, traces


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
    if protocol_version == MCP_PROTOCOL_VERSIONS[0]:
        envelope = {
            "io.modelcontextprotocol/protocolVersion": protocol_version,
            "io.modelcontextprotocol/clientInfo": {"name": "hol-plugin-scanner", "version": "3.61.0"},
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
                "clientInfo": {"name": "hol-plugin-scanner", "version": "3.61.0"},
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
    allowed_result_keys = {"protocolVersion", "capabilities", "tools", "resources", "prompts", "tasks", "extensions"}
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
        summary.append(entry)
    return json.dumps(summary, sort_keys=True, separators=(",", ":"))


def _probe_mcp_stdio_server(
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
    protocol_version = MCP_PROTOCOL_VERSIONS[0] if isinstance(init_result, dict) else None
    if not isinstance(init_result, dict):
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
        protocol_version = init_result.get("protocolVersion") if isinstance(init_result, dict) else None
    protocol_version = protocol_version if isinstance(protocol_version, str) else None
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
    for request_id, field in discovery_fields.items():
        for message in messages:
            result_value = message.get("result")
            if (
                message.get("id") == request_id
                and isinstance(result_value, dict)
                and isinstance(result_value.get(field), list)
            ):
                successful_fields.add(field)
    summary = _mcp_trace_summary(messages)
    stderr_digest = hashlib.sha256(result.stderr.encode()).hexdigest()
    redacted_stderr = f"[stderr redacted; {len(result.stderr.encode())} bytes; sha256={stderr_digest}]"
    evidence_hash = hashlib.sha256(f"{summary}\n{stderr_digest}".encode()).hexdigest()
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
        capabilities=capability_names,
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
            required_fields.issubset(successful_fields),
            f"MCP discovery responses were observed for {', '.join(sorted(successful_fields))}"
            if required_fields.issubset(successful_fields)
            else "MCP discovery did not return successful responses for the advertised surfaces",
            "read-only-probe" if required_fields.issubset(successful_fields) else "protocol",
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
        probe_cases, trace = _probe_mcp_stdio_server(plugin_dir, raw_name, server)
        cases.extend(probe_cases)
        if trace is not None:
            traces.append(trace)
    return cases, traces


def _check_mcp(
    plugin_dir: Path,
    *,
    online: bool,
    behavior: bool,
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
    remote_cases, remote_traces = _check_mcp_http(remotes, online=online)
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
                f'Skills path "{skills_root}" must stay within the plugin and start with "./"',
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
                f'Skills directory "{skills_root}" not found',
                "missing-skill",
            )
        ]

    skill_files = sorted(skills_dir.rglob("SKILL.md"))
    if not skill_files:
        return [VerificationCase("skills", "skill manifests", False, "No SKILL.md found", "missing-skill")]

    frontmatter_issues: list[str] = []
    reference_issues: list[str] = []
    for skill_file in skill_files:
        try:
            content = read_text_file_within_root(plugin_dir, skill_file)
        except (OSError, UnicodeError) as exc:
            frontmatter_issues.append(f"{skill_file.relative_to(plugin_dir)} unreadable: {exc}")
            continue
        parts = content.split("---", 2)
        if len(parts) < 3:
            frontmatter_issues.append(str(skill_file.relative_to(plugin_dir)))
        else:
            frontmatter = parts[1]
            if "name:" not in frontmatter or "description:" not in frontmatter:
                frontmatter_issues.append(str(skill_file.relative_to(plugin_dir)))
        for match in MARKDOWN_LINK_RE.finditer(content):
            target = match.group(1).strip()
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            candidate = (skill_file.parent / target).resolve()
            try:
                candidate.relative_to(plugin_dir.resolve())
            except ValueError:
                reference_issues.append(f"{skill_file.relative_to(plugin_dir)} -> {target}")
                continue
            if not candidate.exists():
                reference_issues.append(f"{skill_file.relative_to(plugin_dir)} -> {target}")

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


def _verify_single_plugin(plugin_dir: Path, *, online: bool, behavior: bool) -> VerificationResult:
    resolved = plugin_dir.resolve()
    mcp_cases, traces = _check_mcp(resolved, online=online, behavior=behavior)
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


def _prefixed_traces(plugin_name: str, traces: tuple[RuntimeTrace, ...]) -> tuple[RuntimeTrace, ...]:
    return tuple(replace(trace, name=f"{plugin_name} · {trace.name}") for trace in traces)


def _verify_repository(repo_root: Path, *, online: bool, behavior: bool) -> VerificationResult:
    discovery = discover_scan_targets(repo_root)
    marketplace_cases = tuple(_check_marketplace(repo_root))
    plugin_results = tuple(
        replace(
            _verify_single_plugin(target.plugin_dir, online=online, behavior=behavior),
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
        for plugin_result in plugin_results
        for trace in _prefixed_traces(plugin_result.plugin_name or "plugin", plugin_result.traces)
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


def verify_plugin(plugin_dir: str | Path, *, online: bool = False, behavior: bool = False) -> VerificationResult:
    resolved = Path(plugin_dir).resolve()
    dsh_candidates = detect_packages(resolved, Ecosystem.DEEPSEEK_HARNESS)
    if dsh_candidates:
        return _verify_deepseek_harness(resolved, dsh_candidates)
    discovery = discover_scan_targets(resolved)
    if discovery.scope == "repository":
        return _verify_repository(resolved, online=online, behavior=behavior)
    return _verify_single_plugin(resolved, online=online, behavior=behavior)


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
