"""Evidence contract for the HOL Plugin Release workflow.

A release run records what the plugin at one commit ships and how it scanned:
the scanner result, the Plugin Kit check summary, the runtimes the Kit can
package it for, and the plugin's permission surface (its MCP servers, the
hosts they reach, the environment variables they read, and whether it ships
hooks). HOL compares the surface with the previous release to show what
changed. When the release declares packages, the evidence also records the
digest and size of its CycloneDX SBOM, which binds that file to the
attestation.

Scanner findings, file contents, prompts, credentials, environment variable
values, header values and actor identity are never included.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath, PureWindowsPath
from typing import Literal, TypedDict
from urllib.parse import urlsplit

from .plugin_release_sbom import SbomSummary
from .score_registry import validate_score_dimensions

SCHEMA_VERSION = "plugin-release/v1"
CLAIM = (
    "This commit was scanned by HOL Guard and checked by the HOL Plugin Kit under the recorded "
    "versions, and the evidence carries a GitHub-signed provenance attestation. It does not mean "
    "vulnerability-free, and packaged runtimes were not load-tested."
)
_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[a-f0-9]{40}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_TEMPLATE_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SEVERITIES = frozenset({"none", "info", "low", "medium", "high", "critical"})
_MAX_SERVERS = 50
_MAX_CODES = 50
_MAX_TEXT = 200

Visibility = Literal["public", "private"]


@dataclass(frozen=True)
class McpServerSurface:
    name: str
    transport: Literal["stdio", "http", "sse"]
    command: str | None
    package: str | None
    host: str | None
    env_vars: tuple[str, ...]


@dataclass(frozen=True)
class RuntimeSupport:
    runtime: str
    supported: bool


class PluginReleasePublicFacts(TypedDict):
    """The exact, already-projected fields shared by both evidence composers."""

    repository: str
    commit_sha: str
    ref: str
    workflow_run_id: str
    guard_version: str
    plugin_name: str | None
    plugin_version: str | None
    scan_profile: str
    score: int
    grade: str
    max_severity: str
    findings_total: int
    check_passed: bool
    check_errors: int
    check_warnings: int
    check_codes: tuple[str, ...]
    runtimes: tuple[RuntimeSupport, ...]
    skills: int
    commands: int
    agents: int
    hooks: bool
    mcp_servers: tuple[McpServerSurface, ...]
    generated_at: str
    visibility: Visibility
    weighted_score: int | None
    score_dimensions: dict[str, dict[str, int | str]] | None


@dataclass(frozen=True)
class PluginReleaseEvidence:
    schema_version: Literal["plugin-release/v1"]
    repository: str
    commit_sha: str
    ref: str
    workflow_run_id: str
    guard_version: str
    plugin_name: str | None
    plugin_version: str | None
    scan_profile: str
    score: int
    grade: str
    max_severity: str
    findings_total: int
    check_passed: bool
    check_errors: int
    check_warnings: int
    check_codes: tuple[str, ...]
    runtimes: tuple[RuntimeSupport, ...]
    skills: int
    commands: int
    agents: int
    hooks: bool
    mcp_servers: tuple[McpServerSurface, ...]
    generated_at: str
    visibility: Visibility
    claim: str
    sensitive_content_included: Literal[False]
    sbom: SbomSummary | None = None
    weighted_score: int | None = None
    score_dimensions: dict[str, dict[str, int | str]] | None = None


def _text(value: object, *, limit: int = _MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned[:limit] if cleaned else None


def _count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def _validated_score_dimensions(
    score_dimensions: Mapping[str, object] | None,
) -> dict[str, dict[str, int | str]] | None:
    return validate_score_dimensions(score_dimensions)


_CREDENTIAL = re.compile(r"(?:^|[.@/=])(?:gh[pousr]_|github_pat_|npm_|sk[-_]|xox[baprs]-)", re.I)
_IDENTIFIER = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,199}")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _command_name(command: str) -> str | None:
    """The program's file name, so local paths never reach the evidence."""

    name = PureWindowsPath(command).name if "\\" in command else PurePosixPath(command).name
    return name if _IDENTIFIER.fullmatch(name) and not _CREDENTIAL.search(name) else None


_LAUNCHER_SWITCHES = {
    "npx": {"-y", "--yes", "--no-install"},
    "bunx": {"--bun", "--no-install"},
    "uvx": {"--offline", "--isolated", "--no-cache"},
    "pnpx": set(),
}
_PACKAGE_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*(?:(?:@|==)[A-Za-z0-9._+~^-]+)?$")


def _package(command: str, args: object) -> str | None:
    """The package a known launcher (npx, bunx, uvx, pnpx) starts.

    Only a value shaped like a package name is kept, so an argument that
    carries a token or a path is never copied into the evidence.
    """

    switches = _LAUNCHER_SWITCHES.get(command.lower().removesuffix(".cmd").removesuffix(".exe"))
    if switches is None or not isinstance(args, list):
        return None
    options = True
    for arg in args:
        if not isinstance(arg, str):
            return None
        if options and arg in switches:
            continue
        if options and arg == "--":
            options = False
            continue
        # An unknown option may consume the next argument as a credential.
        if len(arg) > _MAX_TEXT or not _PACKAGE_RE.fullmatch(arg) or _CREDENTIAL.search(arg):
            return None
        return arg
    return None


def launcher_identity(name: str, server: Mapping[str, object]) -> str | None:
    """Bind the server to the launcher's package without hashing arbitrary arguments."""
    command = server.get("command")
    args = server.get("args")
    if not isinstance(command, str) or len(command) > _MAX_TEXT or not isinstance(args, list):
        return None
    program = _command_name(command.strip())
    if not program or not (package := _package(program, args[:32])):
        return None
    return _launch_digest(name, program.lower(), package)


def _launch_digest(*parts: str) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def registry_launch_identity(entry: Mapping[str, object]) -> str | None:
    """Record only package coordinates. A package name cannot establish ownership."""
    registry, identifier, version = (entry.get(key) for key in ("registryType", "identifier", "version"))
    if not isinstance(registry, str) or registry not in {"npm", "pypi"}:
        return None
    if not isinstance(identifier, str) or len(identifier) > _MAX_TEXT or not _PACKAGE_RE.fullmatch(identifier):
        return None
    if not isinstance(version, str) or not _IDENTIFIER.fullmatch(version):
        return None
    if _CREDENTIAL.search(identifier) or _CREDENTIAL.search(version):
        return None
    return _launch_digest(registry, identifier, version)


def server_binding(name: str, entry: Mapping[str, object]) -> str | None:
    """Keep the relationship between server names and entry points when declarations trade places."""
    command, args = entry.get("command"), entry.get("args")
    if isinstance(command, str) and len(command) <= _MAX_TEXT and isinstance(args, list) and args:
        program = (_command_name(command) or "").lower().removesuffix(".exe")
        script = args[0]
        if program in {"python", "python3"}:
            for script in args[:8]:
                if not isinstance(script, str) or script not in {"-I", "-B", "-S", "-s", "-E", "-u", "-O"}:
                    break
        if not isinstance(script, str) or len(script) > _MAX_TEXT or _CREDENTIAL.search(script):
            return None
        if not re.fullmatch(r"(?:\./)?(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*", script):
            return None
        if (program in {"python", "python3"} and script.endswith(".py")) or (
            program in {"node", "bun"} and script.endswith((".js", ".cjs", ".mjs", ".ts"))
        ):
            return _launch_digest(name, program, script.removeprefix("./"))
    for key in ("httpUrl", "url", "endpoint"):
        url = entry.get(key)
        if isinstance(url, str) and len(url) <= 2048 and (host := public_http_host(url)):
            parts = urlsplit(url)
            return _launch_digest(name, parts.scheme, host, str(parts.port or (443 if parts.scheme == "https" else 80)))
    return None


def public_http_host(url: object) -> str | None:
    """Accept an ordinary DNS name without credentials or local suffixes."""
    if not isinstance(url, str) or "\\" in url or any(c.isspace() or ord(c) < 32 for c in url):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"https", "http"} or parsed.username is not None or parsed.port == 0:
            return None
        host = (parsed.hostname or "").removesuffix(".")
    except ValueError:
        return None
    if len(host) > _MAX_TEXT or "." not in host or _CREDENTIAL.search(host):
        return None
    if host.endswith((".local", ".localhost", ".internal", ".lan", ".corp", ".home", ".arpa", ".onion")):
        return None
    labels = host.split(".")
    if not labels[-1].isalpha() or not all(_DNS_LABEL.fullmatch(label) for label in labels):
        return None
    return host


def _env_vars(server: Mapping[str, object]) -> tuple[str, ...]:
    names: set[str] = set()
    env = server.get("env")
    if isinstance(env, Mapping):
        names.update(value for value in env.values() if isinstance(value, str) and _ENV_NAME_RE.fullmatch(value))
    headers = server.get("headers")
    if isinstance(headers, Mapping):
        for value in headers.values():
            if isinstance(value, str):
                names.update(_TEMPLATE_RE.findall(value))
    # Plugin Kit normalizes env values to source variable names before this step.
    return tuple(sorted(name for name in names if _ENV_NAME_RE.fullmatch(name) and not _CREDENTIAL.search(name)))


def mcp_server_surface(name: str, server: Mapping[str, object]) -> McpServerSurface:
    raw = server.get("command")
    command = raw.strip() if isinstance(raw, str) else ""
    program = _command_name(command) if command else None
    transport_value = server.get("transport")
    transport: Literal["stdio", "http", "sse"]
    if command:
        transport = "stdio"
    elif transport_value == "sse":
        transport = "sse"
    else:
        transport = "http"
    return McpServerSurface(
        name=name if _IDENTIFIER.fullmatch(name) and not _CREDENTIAL.search(name) else "withheld",
        transport=transport,
        command=program,
        package=_package(program, server.get("args")) if program else None,
        host=None if command else public_http_host(server.get("url")),
        env_vars=_env_vars(server),
    )


def project_plugin_release_public_facts(
    *,
    repository: str,
    commit_sha: str,
    ref: str,
    workflow_run_id: str,
    guard_version: str,
    scan_profile: str,
    score: int,
    grade: str,
    max_severity: str,
    findings_total: int,
    check_report: Mapping[str, object],
    visibility: Visibility,
    generated_at: datetime | None = None,
    weighted_score: int | None = None,
    score_dimensions: Mapping[str, object] | None = None,
) -> PluginReleasePublicFacts:
    """Reduce check output to existing public release fields; no raw input leaves this function."""

    if not _REPOSITORY_RE.fullmatch(repository):
        raise ValueError("repository must be owner/name")
    if not _SHA_RE.fullmatch(commit_sha):
        raise ValueError("commit_sha must be a lowercase 40-character git SHA")
    if not ref or len(ref) > 255:
        raise ValueError("ref is invalid")
    if not workflow_run_id.isdigit() or len(workflow_run_id) > 32:
        raise ValueError("workflow_run_id must be numeric")
    if not guard_version or len(guard_version) > 64:
        raise ValueError("guard_version is invalid")
    if not scan_profile or len(scan_profile) > 64:
        raise ValueError("scan_profile is invalid")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise ValueError("score must be an integer from 0 to 100")
    if weighted_score is not None and (
        isinstance(weighted_score, bool) or not isinstance(weighted_score, int) or not 0 <= weighted_score <= 100
    ):
        raise ValueError("weighted_score must be an integer from 0 to 100")
    if not grade or len(grade) > 8:
        raise ValueError("grade is invalid")
    if max_severity not in _SEVERITIES:
        raise ValueError("max_severity is invalid")
    if isinstance(findings_total, bool) or not isinstance(findings_total, int) or findings_total < 0:
        raise ValueError("findings_total must be a non-negative integer")
    if visibility not in {"public", "private"}:
        raise ValueError("visibility must be public or private")
    observed = generated_at or datetime.now(timezone.utc)
    if observed.tzinfo is None:
        raise ValueError("generated_at must be timezone-aware")

    plugin = check_report.get("plugin")
    plugin = plugin if isinstance(plugin, Mapping) else {}
    summary = check_report.get("summary")
    summary = summary if isinstance(summary, Mapping) else {}
    diagnostics = check_report.get("diagnostics")
    codes = sorted(
        {
            code
            for item in (diagnostics if isinstance(diagnostics, Sequence) else ())
            if isinstance(item, Mapping) and isinstance(code := item.get("code"), str) and code
        }
    )[:_MAX_CODES]
    runtimes_value = check_report.get("runtimes")
    runtimes = tuple(
        sorted(
            (
                RuntimeSupport(runtime=runtime[:64], supported=item.get("supported") is True)
                for item in (runtimes_value if isinstance(runtimes_value, Sequence) else ())
                if isinstance(item, Mapping) and isinstance(runtime := item.get("runtime"), str)
            ),
            key=lambda support: support.runtime,
        )
    )
    servers_value = plugin.get("mcp_servers")
    servers = tuple(
        mcp_server_surface(name, server)
        for name, server in sorted((servers_value if isinstance(servers_value, Mapping) else {}).items())
        if isinstance(name, str) and isinstance(server, Mapping)
    )
    if len(servers) > _MAX_SERVERS:
        # A partial surface would hide what the release can reach, so refuse instead of truncating.
        raise ValueError(f"the plugin declares more than {_MAX_SERVERS} MCP servers")
    skills = plugin.get("skills")
    commands = plugin.get("commands")
    agents = plugin.get("agents")

    return PluginReleasePublicFacts(
        repository=repository,
        commit_sha=commit_sha,
        ref=ref,
        workflow_run_id=workflow_run_id,
        guard_version=guard_version,
        plugin_name=_text(plugin.get("name")),
        plugin_version=_text(plugin.get("version"), limit=100),
        scan_profile=scan_profile,
        score=score,
        grade=grade,
        max_severity=max_severity,
        findings_total=findings_total,
        check_passed=check_report.get("passed") is True,
        check_errors=_count(summary.get("errors")),
        check_warnings=_count(summary.get("warnings")),
        check_codes=tuple(codes),
        runtimes=runtimes,
        skills=len(skills) if isinstance(skills, list) else 0,
        commands=len(commands) if isinstance(commands, list) else 0,
        agents=len(agents) if isinstance(agents, list) else 0,
        hooks=isinstance(plugin.get("hooks"), str),
        mcp_servers=servers,
        generated_at=observed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        visibility=visibility,
        weighted_score=weighted_score,
        score_dimensions=_validated_score_dimensions(score_dimensions),
    )


def build_plugin_release_evidence(
    *,
    repository: str,
    commit_sha: str,
    ref: str,
    workflow_run_id: str,
    guard_version: str,
    scan_profile: str,
    score: int,
    grade: str,
    max_severity: str,
    findings_total: int,
    check_report: Mapping[str, object],
    visibility: Visibility,
    generated_at: datetime | None = None,
    weighted_score: int | None = None,
    score_dimensions: Mapping[str, object] | None = None,
) -> PluginReleaseEvidence:
    """Build evidence with the existing public Python compatibility API."""

    facts = project_plugin_release_public_facts(
        repository=repository,
        commit_sha=commit_sha,
        ref=ref,
        workflow_run_id=workflow_run_id,
        guard_version=guard_version,
        scan_profile=scan_profile,
        score=score,
        grade=grade,
        max_severity=max_severity,
        findings_total=findings_total,
        check_report=check_report,
        visibility=visibility,
        generated_at=generated_at,
        weighted_score=weighted_score,
        score_dimensions=score_dimensions,
    )
    return PluginReleaseEvidence(
        schema_version=SCHEMA_VERSION,
        claim=CLAIM,
        sensitive_content_included=False,
        **facts,
    )


def plugin_release_evidence_dict(evidence: PluginReleaseEvidence) -> dict[str, object]:
    document = asdict(evidence)
    if document["sbom"] is None:
        # Evidence without an SBOM keeps the exact bytes, and digest, it had before the field existed.
        del document["sbom"]
    if document["weighted_score"] is None:
        del document["weighted_score"]
    if document["score_dimensions"] is None:
        del document["score_dimensions"]
    return document


def plugin_release_evidence_json(evidence: PluginReleaseEvidence) -> str:
    return json.dumps(plugin_release_evidence_dict(evidence), sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def plugin_release_evidence_sha256(evidence: PluginReleaseEvidence) -> str:
    return hashlib.sha256(plugin_release_evidence_json(evidence).encode("utf-8")).hexdigest()
