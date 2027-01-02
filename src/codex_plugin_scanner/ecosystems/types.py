"""Core ecosystem detection and normalization types."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Literal


class Ecosystem(str, Enum):
    """Supported plugin ecosystems."""

    CODEX = "codex"
    AGENT_PLUGINS = "agent-plugins"
    CLAUDE = "claude"
    CURSOR = "cursor"
    DEEPSEEK_HARNESS = "deepseek-harness"
    GEMINI = "gemini"
    KIMI = "kimi"
    OPENCODE = "opencode"
    MCP = "mcp"
    SKILL = "skill"


@dataclass(frozen=True, slots=True)
class PackageCandidate:
    """A detected package candidate before parsing."""

    ecosystem: Ecosystem
    package_kind: str
    root_path: Path
    manifest_path: Path | None = None
    detection_reason: str = ""
    manifest_entry: dict[str, object] | None = None
    manifest_entry_index: int | None = None
    marketplace_manifest_path: Path | None = None
    source_entry: Path | None = None
    required_evidence_unavailable: str | None = None


@dataclass(frozen=True, slots=True)
class NormalizedPackage:
    """Normalized package representation used by the scanner pipeline."""

    ecosystem: Ecosystem
    package_kind: str
    root_path: Path
    manifest_path: Path | None = None
    name: str | None = None
    version: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)
    components: dict[str, tuple[str, ...]] = field(default_factory=dict)
    policies: dict[str, str] = field(default_factory=dict)
    raw_manifest: dict[str, object] = field(default_factory=dict)
    manifest_parse_error: bool = False
    manifest_parse_error_reason: str | None = None
    component_manifests: tuple[dict[str, object], ...] = ()
    portable_hook_capabilities: tuple[str, ...] = ()
    manifest_entry_index: int | None = None
    marketplace_manifest_path: Path | None = None
    marketplace_entry_name: str | None = None
    marketplace_conflicting_components: tuple[str, ...] = ()
    marketplace_hooks_invalid: bool = False
    inline_components: tuple[str, ...] = ()
    openai_hook_sources_unchecked: int = 0
    openai_settings_unchecked: tuple[str, ...] = ()
    openai_settings_source: str | None = None
    native_wrapper_kind: Literal["authored", "compatible", "invalid"] | None = field(
        default=None, repr=False, compare=False
    )
