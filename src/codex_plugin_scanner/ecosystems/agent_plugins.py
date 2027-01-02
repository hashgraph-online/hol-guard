"""Discover portable Agent Plugins by their declared manifest format."""

from __future__ import annotations

from itertools import islice
from pathlib import Path

from ..skill_frontmatter import resolve_skill_files
from .native_projection import detect_adapter, parse_adapter
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_MAX_PORTABLE_SKILLS = 1_000


def portable_skill_files(root: Path) -> tuple[tuple[Path, ...], bool]:
    """Identify the bounded set of fixed-location skill components and unsafe siblings."""
    skills_dir = root / "skills"
    files, unsafe_entries = resolve_skill_files(root, skills_dir, portable=True)
    portable_files = (path for path in files if path.parent.parent == skills_dir and not path.is_symlink())
    return tuple(islice(portable_files, _MAX_PORTABLE_SKILLS)), unsafe_entries


class AgentPluginsAdapter:
    """Recognize a specification declaration, independently of conformance."""

    ecosystem_id = Ecosystem.AGENT_PLUGINS

    def detect(self, root: Path) -> list[PackageCandidate]:
        return detect_adapter(root, self.ecosystem_id)

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        return parse_adapter(candidate)
