"""Read Agent Skills metadata without expanding YAML merges."""

from __future__ import annotations

from pathlib import Path
from typing import cast

import yaml
from yaml.nodes import MappingNode

from .path_support import read_text_file_within_root


class _SkillLoader(yaml.SafeLoader):
    def flatten_mapping(self, node: MappingNode) -> None:
        if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
            raise yaml.YAMLError("YAML merge keys are unsupported")
        super().flatten_mapping(node)


def read_skill_metadata(root: Path, skill_file: Path) -> dict[str, object] | None:
    """Read bounded frontmatter. File read errors are handled by the caller."""
    content = read_text_file_within_root(root, skill_file)
    lines = content.splitlines()
    if not lines or lines[0].rstrip(" \t") != "---":
        return None
    closing = next((index for index in range(1, len(lines)) if lines[index].rstrip(" \t") == "---"), None)
    if closing is None:
        return None
    frontmatter = "\n".join(lines[1:closing])
    if len(frontmatter) > 32_768:
        return None
    try:
        parsed: object = yaml.load(frontmatter, Loader=_SkillLoader)
    except (AttributeError, KeyError, RecursionError, ValueError, yaml.YAMLError):
        return None
    return cast("dict[str, object]", parsed) if isinstance(parsed, dict) else None
