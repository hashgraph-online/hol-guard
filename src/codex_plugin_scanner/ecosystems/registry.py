"""Adapter registry and selection helpers."""

from __future__ import annotations

from .agent_plugins import AgentPluginsAdapter
from .base import EcosystemAdapter
from .claude import ClaudeAdapter
from .codex import CodexAdapter
from .cursor import CursorAdapter
from .deepseek_harness import DeepSeekHarnessAdapter
from .gemini import GeminiAdapter
from .kimi import KimiAdapter
from .mcp import MCPAdapter
from .opencode import OpenCodeAdapter
from .skill import SkillAdapter
from .types import Ecosystem


def get_default_adapters() -> tuple[EcosystemAdapter, ...]:
    """Return the built-in ecosystem adapters."""

    return (
        AgentPluginsAdapter(),
        CodexAdapter(),
        ClaudeAdapter(),
        CursorAdapter(),
        DeepSeekHarnessAdapter(),
        GeminiAdapter(),
        KimiAdapter(),
        OpenCodeAdapter(),
        MCPAdapter(),
        SkillAdapter(),
    )


def resolve_ecosystem(value: str | None) -> Ecosystem | None:
    """Resolve a CLI ecosystem value."""

    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in ("", "auto"):
        return None
    if lowered in ("dsh", "deepseek_harness"):
        lowered = Ecosystem.DEEPSEEK_HARNESS.value
    try:
        return Ecosystem(lowered)
    except ValueError:
        return None


def list_supported_ecosystems() -> tuple[str, ...]:
    """List supported ecosystem ids."""

    return tuple(adapter.ecosystem_id.value for adapter in get_default_adapters())
