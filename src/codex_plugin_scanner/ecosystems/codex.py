"""Codex ecosystem adapter."""

from __future__ import annotations

from pathlib import Path

from ._json_support import load_json_object
from .native_projection import detect_adapter, parse_adapter
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_load_json = load_json_object


class CodexAdapter:
    """Adapter for Codex plugin repositories."""

    ecosystem_id = Ecosystem.CODEX

    def detect(self, root: Path) -> list[PackageCandidate]:
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)
