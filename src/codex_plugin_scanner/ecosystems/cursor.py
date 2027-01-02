"""Read packaged Cursor plugins and local marketplace entries without loading them."""

from __future__ import annotations

import re
from pathlib import Path

from .native_projection import detect_adapter, parse_adapter
from .types import Ecosystem, NormalizedPackage, PackageCandidate

PLUGIN = ".cursor-plugin/plugin.json"
MARKETPLACE = ".cursor-plugin/marketplace.json"
_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
_MAX_BYTES = 1024 * 1024
_MAX_REFS = 128
_MAX_ENTRIES = 4096
_INSTRUCTIONS = ("skills", "rules", "agents", "commands")
_CONFIGS = (("hooks", "hooks", "hooks/hooks.json"), ("mcpServers", "mcp_files", "mcp.json"))


class CursorAdapter:
    ecosystem_id = Ecosystem.CURSOR

    def detect(self, root: Path) -> list[PackageCandidate]:
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)
