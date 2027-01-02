"""Claude Code ecosystem adapter."""

from __future__ import annotations

from pathlib import Path
from typing import TypeGuard

from ._json_support import load_json_object
from .native_projection import detect_adapter, parse_adapter
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_load_json = load_json_object
_PATH_COMPONENTS = {
    "commands": ("commands", "*.md"),
    "agents": ("agents", "*.md"),
    "outputStyles": ("output-styles", "*.md"),
    "themes": ("themes", "*.json"),
}
_MARKETPLACE_COMPONENTS = (*_PATH_COMPONENTS, "skills", "hooks")
_DISPLAY_FIELDS = ("displayName", "description", "author", "homepage", "repository", "license", "keywords")


def is_hook_event_map(declaration: object) -> TypeGuard[dict[str, list[object]]]:
    return isinstance(declaration, dict) and all(
        isinstance(event, str) and isinstance(matchers, list) for event, matchers in declaration.items()
    )


class ClaudeAdapter:
    """Adapter for Claude Code plugins and marketplaces."""

    ecosystem_id = Ecosystem.CLAUDE

    def detect(self, root: Path) -> list[PackageCandidate]:
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)
