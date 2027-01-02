"""Standalone Agent Skill adapter."""

from __future__ import annotations

from pathlib import Path

from .native_projection import detect_adapter, parse_adapter
from .types import Ecosystem, NormalizedPackage, PackageCandidate


class SkillAdapter:
    """Detect SKILL.md packages when no host plugin manifest is present."""

    ecosystem_id = Ecosystem.SKILL

    def detect(self, root: Path) -> list[PackageCandidate]:
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)
