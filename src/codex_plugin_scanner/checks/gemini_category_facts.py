"""Gemini's host-owned observations; no raw path, version or URL crosses IPC."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ..ecosystems.types import NormalizedPackage
from ..path_support import is_safe_relative_path
from .security_mcp_transport import mcp_transport_url_hardened


@dataclass(frozen=True, slots=True)
class GeminiObservation:
    name_present: bool
    version: str | None
    paths: tuple[str, ...]
    command_valid: tuple[bool, ...]
    context_path: str | None
    context: str
    mcp: str
    exclude_tools_valid: bool
    hooks_incomplete: bool
    transport_hardened: tuple[bool, ...]

    def request(self) -> tuple[dict[str, object], tuple[str, ...]]:
        decimal = None
        if self.version is not None:
            chars: list[str] = []
            for char in self.version:
                if char.isdecimal():
                    kind = "0"
                elif char in ".\n":
                    kind = char
                else:
                    kind = "x"
                # The parser's decimal-run length does not affect the native
                # syntax predicate. Preserve enough shape to prove any
                # longer normalized sequence invalid without sending the value.
                if kind == "0" and chars and chars[-1] == "0":
                    continue
                chars.append(kind)
                if len(chars) == 7:
                    break
            decimal = "".join(chars)
        return (
            {
                "name_present": self.name_present,
                "decimal_version": decimal,
                "command_valid": list(self.command_valid),
                "context": self.context,
                "mcp": self.mcp,
                "exclude_tools_valid": self.exclude_tools_valid,
                "hooks_incomplete": self.hooks_incomplete,
                "transport_hardened": list(self.transport_hardened),
            },
            ("gemini-extension.json", "hooks/hooks.json", self.version or "", self.context_path or "", *self.paths),
        )


def nonblank_text(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def context_observation(package: NormalizedPackage, context: str | None) -> str:
    if context is None:
        return "absent"
    if not is_safe_relative_path(package.root_path, context):
        return "unsafe"
    return "present" if (package.root_path / context).exists() else "missing"


def command_observation(
    package: NormalizedPackage, paths: tuple[str, ...], parse_toml: Callable[[str], object]
) -> tuple[bool, ...]:
    # Keep the exact interpreter and historical Exception boundary.
    observations = []
    for relative_path in paths:
        path = package.root_path / relative_path
        try:
            parse_toml(path.read_text(encoding="utf-8"))
        except Exception:
            observations.append(False)
        else:
            observations.append(True)
    return tuple(observations)


def mcp_urls(servers: object) -> list[str]:
    if not isinstance(servers, dict):
        return []
    return [
        url
        for server in servers.values()
        if isinstance(server, dict)
        for key in ("url", "httpUrl")
        if isinstance(url := server.get(key), str)
    ]


def _exclude_tools_valid(value: object) -> bool:
    return value is None or (isinstance(value, list) and all(isinstance(item, str) for item in value))


def prepare_gemini_observation(package: NormalizedPackage, parse_toml: Callable[[str], object]) -> GeminiObservation:
    manifest = package.raw_manifest
    version = nonblank_text(manifest.get("version"))
    paths = tuple(package.components.get("commands", ()))
    servers = manifest.get("mcpServers")
    urls = mcp_urls(servers)
    context = nonblank_text(manifest.get("contextFileName"))
    # The same reads/observations are ordered exactly as the legacy category.
    command_valid = command_observation(package, paths, parse_toml)
    context_state = context_observation(package, context)
    transport_hardened = tuple(mcp_transport_url_hardened(url) for url in urls)
    if isinstance(servers, dict):
        mcp = "object"
    elif servers is None:
        mcp = "absent"
    else:
        mcp = "invalid"
    return GeminiObservation(
        name_present=nonblank_text(manifest.get("name")) is not None,
        version=version,
        paths=paths,
        command_valid=command_valid,
        context_path=context,
        context=context_state,
        mcp=mcp,
        exclude_tools_valid=_exclude_tools_valid(manifest.get("excludeTools")),
        hooks_incomplete=package.metadata.get("hooks_incomplete") == "true",
        transport_hardened=transport_hardened,
    )
