"""Read Agent Skills metadata without expanding YAML merges."""

from __future__ import annotations

from pathlib import Path
from typing import cast

import yaml
from yaml.nodes import MappingNode

from .path_support import read_text_file_within_root, resolves_within_root


class _SkillLoader(yaml.SafeLoader):
    def flatten_mapping(self, node: MappingNode) -> None:
        if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
            raise yaml.YAMLError("YAML merge keys are unsupported")
        super().flatten_mapping(node)


class _VerificationLoader(_SkillLoader):
    def get_single_node(self) -> yaml.Node | None:
        node = super().get_single_node()
        if isinstance(node, MappingNode):
            seen: set[str] = set()
            for key, _ in node.value:
                if not isinstance(key, yaml.ScalarNode) or key.tag != "tag:yaml.org,2002:str":
                    raise yaml.YAMLError("Skill field names must be plain string keys")
                if key.value in ("name", "description"):
                    if key.value in seen:
                        raise yaml.YAMLError("Duplicate required skill field")
                    seen.add(key.value)
        return node


def resolve_skill_files(root: Path, skills_dir: Path) -> tuple[tuple[Path, ...], bool]:
    """List in-root skill files and report entries that resolve outside the package."""
    if not resolves_within_root(root, skills_dir, require_exists=True):
        return (), True
    safe_files: list[Path] = []
    unsafe_entries_detected = False
    for skill_path in sorted(skills_dir.glob("**/SKILL.md")):
        if not skill_path.is_file():
            continue
        if resolves_within_root(root, skill_path, require_exists=True):
            safe_files.append(skill_path)
        else:
            unsafe_entries_detected = True
    return tuple(safe_files), unsafe_entries_detected


def skill_frontmatter_end(lines: list[str]) -> int | None:
    """Locate the closing delimiter of a skill document's YAML frontmatter."""
    if not lines or lines[0].rstrip(" \t") != "---":
        return None
    return next((index for index in range(1, len(lines)) if lines[index].rstrip(" \t") == "---"), None)


def read_skill_metadata(root: Path, skill_file: Path) -> dict[str, object] | None:
    """Read bounded frontmatter. File read errors are handled by the caller."""
    return parse_skill_metadata(read_text_file_within_root(root, skill_file))


def parse_skill_metadata(content: str, *, verify: bool = False) -> dict[str, object] | None:
    """Parse the frontmatter of an in-memory skill document."""
    lines = content.splitlines()
    closing = skill_frontmatter_end(lines)
    if closing is None:
        return None
    frontmatter = "\n".join(lines[1:closing])
    if len(frontmatter) > 32_768:
        return None
    try:
        parsed: object = yaml.load(frontmatter, Loader=_VerificationLoader if verify else _SkillLoader)
    except (AttributeError, KeyError, OverflowError, RecursionError, ValueError, yaml.YAMLError):
        return None
    return cast("dict[str, object]", parsed) if isinstance(parsed, dict) else None
