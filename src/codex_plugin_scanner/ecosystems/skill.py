"""Standalone Agent Skill adapter."""

from __future__ import annotations

from pathlib import Path
from typing import cast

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
        text = ""
        if skill_path is not None:
            try:
                text = skill_path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                text = ""
        frontmatter = _frontmatter(text)
        return NormalizedPackage(
            ecosystem=Ecosystem.SKILL,
            package_kind=candidate.package_kind,
            root_path=candidate.root_path,
            manifest_path=skill_path,
            name=frontmatter.get("name") or candidate.root_path.name,
            metadata={key: frontmatter[key] for key in ("description", "license") if key in frontmatter},
            components={"skills": (skill_path.name,) if skill_path else ()},
            raw_manifest=cast(dict[str, object], frontmatter),
        )


def _frontmatter(text: str) -> dict[str, str]:
    if not text.startswith("---"):
        return {}
    lines = text.splitlines()[1:]
    values: dict[str, str] = {}
    for line in lines:
        if line.strip() == "---":
            break
        key, separator, value = line.partition(":")
        if separator and key.strip() in {"name", "description", "license"}:
            cleaned = value.strip().strip("'\"")
            if cleaned:
                values[key.strip()] = cleaned[:500]
    return values
