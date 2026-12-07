"""Standalone Agent Skill adapter."""

from __future__ import annotations

from contextlib import suppress
from pathlib import Path

from ..capabilities import CAPABILITY_MANIFEST_KEYS
from ..skill_frontmatter import read_skill_metadata
from .base import iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate


class SkillAdapter:
    """Detect SKILL.md packages when no host plugin manifest is present."""

    ecosystem_id = Ecosystem.SKILL

    def detect(self, root: Path) -> list[PackageCandidate]:
        return [
            PackageCandidate(
                ecosystem=Ecosystem.SKILL,
                package_kind="skill",
                root_path=skill_path.parent,
                manifest_path=skill_path,
                detection_reason="found standalone SKILL.md",
            )
            for skill_path in iter_safe_recursive_files(root, root, "SKILL.md")
        ]

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        skill_path = candidate.manifest_path
        frontmatter: dict[str, object] = {}
        if skill_path is not None:
            with suppress(OSError, UnicodeError, RuntimeError):
                frontmatter = read_skill_metadata(candidate.root_path, skill_path) or {}
        fields = {
            key: value
            for key in ("name", "description", "license")
            if isinstance(value := frontmatter.get(key), str) and value.strip()
        }
        declared_fields = {
            key: frontmatter[key] for key in CAPABILITY_MANIFEST_KEYS if key in frontmatter
        }
        return NormalizedPackage(
            ecosystem=Ecosystem.SKILL,
            package_kind=candidate.package_kind,
            root_path=candidate.root_path,
            manifest_path=skill_path,
            name=fields.get("name") or candidate.root_path.name,
            metadata={key: fields[key] for key in ("description", "license") if key in fields},
            components={"skills": (skill_path.name,) if skill_path else ()},
            raw_manifest={**fields, **declared_fields},
        )
