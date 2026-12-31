"""Capture local Kimi shape, lexical and filesystem observations without sending source data."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import urlparse

from ..ecosystems.types import NormalizedPackage
from ..object_support import string_keyed_mapping
from ..path_support import is_safe_relative_path
from .kimi_support import looks_like_path, manifest_label, object_sequence
from .security import DANGEROUS_MCP_PATTERNS


@dataclass(frozen=True, slots=True)
class Issue:
    kind: str
    arguments: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Observation:
    check: str
    label: str
    issues: tuple[Issue, ...]
    applicable: bool = True


KIMI_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
KIMI_SEMVER_RE = re.compile(
    "".join(
        (
            r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)",
            r"(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?",
            r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$",
        )
    )
)
SHELL_INTERPRETERS = frozenset({"bash", "cmd", "dash", "fish", "ksh", "powershell", "pwsh", "sh", "zsh"})
KIMI_MANIFEST_PATHS = ("skills", "agents", "commands")
UNSUPPORTED_RUNTIME_FIELDS = ("tools", "apps", "inject", "configFile")


def _path_values(value: object) -> tuple[str, ...] | None:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        items = cast(list[object], value)
        if all(isinstance(item, str) for item in items):
            return tuple(cast(str, item) for item in items)
    return None


def observe_manifest(package: NormalizedPackage) -> Observation:
    if package.manifest_parse_error:
        reason = package.manifest_parse_error_reason or "invalid-json"
        return Observation("manifest", manifest_label(package), (Issue("manifest-invalid", (reason,)),))
    name = package.raw_manifest.get("name")
    version = package.raw_manifest.get("version")
    findings: list[Issue] = []
    if not isinstance(name, str) or not KIMI_NAME_RE.fullmatch(name):
        findings.append(Issue("name-invalid"))
    if version is not None and (not isinstance(version, str) or not KIMI_SEMVER_RE.fullmatch(version)):
        findings.append(Issue("version-invalid"))
    if not findings:
        return Observation("manifest", manifest_label(package), ())
    return Observation("manifest", manifest_label(package), tuple(findings))


def observe_declared_paths(package: NormalizedPackage) -> Observation:
    manifest = package.raw_manifest
    findings: list[Issue] = []
    for field in KIMI_MANIFEST_PATHS:
        value = manifest.get(field)
        if value is None:
            continue
        paths = _path_values(value)
        if paths is None:
            findings.append(Issue("paths-invalid", (field,)))
            continue
        for value_path in paths:
            if not is_safe_relative_path(package.root_path, value_path, require_prefix=True, require_exists=True):
                findings.append(Issue("path-unsafe-or-missing", (field, value_path)))
                continue
            target = package.root_path / value_path
            if target.is_symlink():
                findings.append(Issue("path-symlink-unsupported", (field, value_path)))
                continue
            if field in {"agents", "commands"} and target.is_file() and target.suffix.lower() != ".md":
                findings.append(Issue("markdown-path-invalid", (field, value_path)))
    system_prompt_path = manifest.get("systemPromptPath")
    system_prompt_target = package.root_path / system_prompt_path if isinstance(system_prompt_path, str) else None
    system_prompt_is_safe = isinstance(system_prompt_path, str) and is_safe_relative_path(
        package.root_path, system_prompt_path, require_prefix=True, require_exists=True
    )
    if system_prompt_path is not None and (
        system_prompt_target is None
        or not system_prompt_is_safe
        or not system_prompt_target.is_file()
        or system_prompt_target.is_symlink()
    ):
        findings.append(Issue("system-prompt-path-invalid"))
    if not findings:
        return Observation("paths", manifest_label(package), ())
    return Observation("paths", manifest_label(package), tuple(findings))


def observe_manifest_shapes(package: NormalizedPackage) -> Observation:
    manifest = package.raw_manifest
    findings: list[Issue] = []
    interface = manifest.get("interface")
    interface_mapping = string_keyed_mapping(interface)
    # Kimi Work adds structured metadata; only the documented display fields are strings.
    display_fields = (
        "displayName",
        "shortDescription",
        "longDescription",
        "developerName",
        "websiteURL",
    )
    if interface is not None and (
        interface_mapping is None
        or any(key in interface_mapping and not isinstance(interface_mapping[key], str) for key in display_fields)
    ):
        findings.append(Issue("interface-invalid"))
    session_start = manifest.get("sessionStart")
    session_start_mapping = string_keyed_mapping(session_start)
    if session_start is not None and (
        session_start_mapping is None or not isinstance(session_start_mapping.get("skill"), str)
    ):
        findings.append(Issue("session-start-invalid"))
    system_prompt = manifest.get("systemPrompt")
    if system_prompt is not None and (
        not isinstance(system_prompt, str) or len(system_prompt.encode("utf-8")) > 32 * 1024
    ):
        findings.append(Issue("system-prompt-invalid"))
    unsupported = [field for field in UNSUPPORTED_RUNTIME_FIELDS if field in manifest]
    if unsupported:
        findings.append(Issue("unsupported-runtime-fields", (", ".join(unsupported),)))
    if not findings:
        return Observation("shapes", manifest_label(package), ())
    return Observation("shapes", manifest_label(package), tuple(findings))


def observe_mcp_servers(package: NormalizedPackage) -> Observation:
    raw_servers = package.raw_manifest.get("mcpServers")
    if raw_servers is None:
        return Observation("mcp", manifest_label(package), (), applicable=False)
    servers = string_keyed_mapping(raw_servers)
    if servers is None:
        finding = Issue("mcp-servers-invalid")
        return Observation("mcp", manifest_label(package), (finding,))

    findings: list[Issue] = []
    for name, server_value in servers.items():
        server = string_keyed_mapping(server_value)
        if server is None:
            findings.append(Issue("mcp-server-invalid"))
            continue
        command = server.get("command")
        url = server.get("url")
        if (isinstance(command, str)) == (isinstance(url, str)):
            findings.append(Issue("mcp-transport-invalid", (name,)))
            continue
        if isinstance(command, str):
            raw_args = object_sequence(server.get("args")) or []
            joined = " ".join([command, *[item for item in raw_args if isinstance(item, str)]])
            command_name = Path(command).name.lower()
            launches_shell_code = command_name in SHELL_INTERPRETERS and any(
                item.lower() in {"-c", "/c", "-command"} for item in raw_args if isinstance(item, str)
            )
            if launches_shell_code or any(pattern.search(joined) for pattern in DANGEROUS_MCP_PATTERNS):
                findings.append(Issue("mcp-command-dangerous", (name,)))
            command_is_path = looks_like_path(command)
            if command_is_path and not command.startswith("./"):
                findings.append(Issue("mcp-command-path-prefix", (name,)))
            elif command.startswith("./") and not is_safe_relative_path(
                package.root_path, command, require_prefix=True, require_exists=True
            ):
                findings.append(Issue("mcp-command-path-contained", (name,)))
            elif command.startswith("./") and (package.root_path / command).is_symlink():
                findings.append(Issue("mcp-command-symlink-unsupported", (name,)))
            elif command.startswith("./") and not (package.root_path / command).is_file():
                findings.append(Issue("mcp-command-not-file", (name,)))
        if isinstance(url, str):
            parsed = urlparse(url)
            loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            secure_remote = parsed.scheme == "https" and parsed.hostname is not None
            secure_loopback = parsed.scheme == "http" and loopback
            has_credentials = parsed.username is not None or parsed.password is not None
            if not (secure_remote or secure_loopback) or has_credentials or bool(parsed.fragment):
                findings.append(Issue("mcp-url-insecure", (name,)))
        args = server.get("args")
        env = server.get("env")
        args_sequence = object_sequence(args)
        if args is not None and (args_sequence is None or not all(isinstance(item, str) for item in args_sequence)):
            findings.append(Issue("mcp-args-invalid", (name,)))
        if args_sequence is not None:
            for arg in args_sequence:
                if not isinstance(arg, str) or not looks_like_path(arg):
                    continue
                if not arg.startswith("./"):
                    findings.append(Issue("mcp-arg-path-prefix", (name, arg)))
                    continue
                arg_target = package.root_path / arg
                if (
                    not is_safe_relative_path(package.root_path, arg, require_prefix=True, require_exists=True)
                    or arg_target.is_symlink()
                ):
                    findings.append(Issue("mcp-arg-path-contained", (name, arg)))
        env_mapping = string_keyed_mapping(env)
        if env is not None and (
            env_mapping is None or not all(isinstance(value, str) for value in env_mapping.values())
        ):
            findings.append(Issue("mcp-env-invalid", (name,)))
        cwd = server.get("cwd")
        cwd_target = package.root_path / cwd if isinstance(cwd, str) else None
        cwd_is_safe = isinstance(cwd, str) and is_safe_relative_path(
            package.root_path, cwd, require_prefix=True, require_exists=True
        )
        if cwd is not None and (
            cwd_target is None or not cwd_is_safe or cwd_target.is_symlink() or not cwd_target.is_dir()
        ):
            findings.append(Issue("mcp-cwd-invalid", (name,)))

    if not findings:
        return Observation("mcp", manifest_label(package), ())
    return Observation("mcp", manifest_label(package), tuple(findings))
