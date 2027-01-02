"""Kimi Code plugin ecosystem adapter."""

from __future__ import annotations

from pathlib import Path

from .native_projection import detect_adapter, parse_adapter
from .types import Ecosystem, NormalizedPackage, PackageCandidate


class KimiAdapter:
    """Adapter for native Kimi Code plugin bundles."""

    ecosystem_id: Ecosystem = Ecosystem.KIMI

    def detect(self, root: Path) -> list[PackageCandidate]:
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)
