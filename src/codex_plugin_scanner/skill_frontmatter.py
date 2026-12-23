"""Read Agent Skills metadata without expanding YAML merges."""

from __future__ import annotations

import os
import re
from collections.abc import Hashable
from pathlib import Path
from typing import cast

import yaml
from yaml.nodes import MappingNode

from .path_support import read_text_file_within_root, resolves_within_root

_SKILL_NAME_RE = re.compile(r"^(?=.{1,64}$)[a-z0-9]+(?:-[a-z0-9]+)*$")


def skill_field_issue(fields: dict[str, object], directory: str) -> str | None:
    name, description = fields.get("name"), fields.get("description")
    if not isinstance(name, str) or not name or not isinstance(description, str) or not description.strip():
        return "name and description are required"
    if not _SKILL_NAME_RE.fullmatch(name) or name != directory:
        return "name must match its directory and use lowercase hyphenated form"
    if len(description) > 1024:
        return "description must be at most 1024 characters"
    return skill_optional_field_issue(fields)


def skill_optional_field_issue(fields: dict[str, object]) -> str | None:
    for name in ("license", "compatibility", "allowed-tools"):
        if name not in fields:
            continue
        value = fields[name]
        if not isinstance(value, str):
            return f"{name} must be a string"
        if name == "compatibility" and not value.strip():
            return "compatibility must be a non-empty string"
        if name == "compatibility" and len(value) > 500:
            return "compatibility must be at most 500 characters"

    if "metadata" in fields:
        metadata = fields["metadata"]
        if not isinstance(metadata, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in metadata.items()
        ):
            return "metadata must map strings to strings"
    return None


class _SkillLoader(yaml.SafeLoader):
    def flatten_mapping(self, node: MappingNode) -> None:
        if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
            raise yaml.YAMLError("YAML merge keys are unsupported")
        super().flatten_mapping(node)


class _StandaloneLoader(_SkillLoader):
    require_string_keys = False

    def flatten_mapping(self, node: MappingNode) -> None:
        # Check every mapping before the YAML loader can overwrite a repeated key.
        seen: set[object] = set()
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode):
                raise yaml.YAMLError("Skill field names must be plain string keys")
            if self.require_string_keys and key.tag != "tag:yaml.org,2002:str":
                raise yaml.YAMLError("Skill field names must be plain string keys")
            # Use the same key as the resulting mapping, including equivalent numeric forms.
            identity: object = self.construct_object(key)
            if not isinstance(identity, Hashable):
                raise yaml.YAMLError("Invalid skill field key")
            if identity in seen:
                raise yaml.YAMLError("Duplicate skill field")
            seen.add(identity)
        super().flatten_mapping(node)


class _VerificationLoader(_StandaloneLoader):
    require_string_keys = True


def has_unsafe_skill_entries(skills_dir: Path) -> bool:
    """Detect links and unreadable subtrees omitted by recursive glob."""

    def propagate(error: OSError) -> None:
        raise error

    try:
        for parent, directories, files in os.walk(skills_dir, onerror=propagate, followlinks=False):
            if any((Path(parent) / name).is_symlink() for name in directories):
                return True
            for name in files:
                entry = Path(parent) / name
                if entry.is_symlink() and not entry.exists():
                    return True
    except OSError:
        return True
    return False


def resolve_skill_files(root: Path, skills_dir: Path, *, portable: bool = False) -> tuple[tuple[Path, ...], bool]:
    """List in-root skill files and report entries that resolve outside the package."""
    if skills_dir.is_symlink() or not resolves_within_root(root, skills_dir, require_exists=True):
        return (), True
    safe_files: list[Path] = []
    unsafe_entries_detected = has_unsafe_skill_entries(skills_dir)
    for skill_path in sorted(skills_dir.glob("**/SKILL.md")):
        if skill_path.is_symlink():
            # A portable alias does not own its independent in-package target.
            if not portable or not resolves_within_root(root, skill_path, require_exists=True):
                unsafe_entries_detected = True
            continue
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


def read_skill_metadata(root: Path, skill_file: Path, *, standalone: bool = False) -> dict[str, object] | None:
    """Read bounded frontmatter. File read errors are handled by the caller."""
    loader = _StandaloneLoader if standalone else _SkillLoader
    return _parse_frontmatter(read_text_file_within_root(root, skill_file), loader)


def parse_skill_metadata(content: str, *, verify: bool = False) -> dict[str, object] | None:
    """Parse the frontmatter of an in-memory skill document."""
    return _parse_frontmatter(content, _VerificationLoader if verify else _SkillLoader)


def _parse_frontmatter(content: str, loader: type[_SkillLoader]) -> dict[str, object] | None:
    lines = content.splitlines()
    closing = skill_frontmatter_end(lines)
    if closing is None:
        return None
    frontmatter = "\n".join(lines[1:closing])
    if len(frontmatter) > 32_768:
        return None
    try:
        parsed: object = yaml.load(frontmatter, Loader=loader)
    except (AttributeError, IndexError, KeyError, OverflowError, RecursionError, TypeError, ValueError, yaml.YAMLError):
        return None
    return cast("dict[str, object]", parsed) if isinstance(parsed, dict) else None
