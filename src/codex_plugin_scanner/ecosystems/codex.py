"""Codex ecosystem adapter."""

from __future__ import annotations

from pathlib import Path

from ..checks.manifest_support import codex_skill_path
from ._json_support import load_json_object
from .base import iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_load_json = load_json_object


class CodexAdapter:
    """Adapter for Codex plugin repositories."""

    ecosystem_id = Ecosystem.CODEX

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        for manifest_path in iter_safe_recursive_files(root, root, "plugin.json"):
            if manifest_path.parent.name != ".codex-plugin":
                continue
            package_root = manifest_path.parent.parent
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.CODEX,
                    package_kind="single-plugin",
                    root_path=package_root,
                    manifest_path=manifest_path,
                    detection_reason="found .codex-plugin/plugin.json",
                )
            )
        for marketplace_path in iter_safe_recursive_files(root, root, "marketplace.json"):
            package_root = None
            if marketplace_path.parent.name == "plugins" and marketplace_path.parent.parent.name == ".agents":
                package_root = marketplace_path.parent.parent.parent
            elif (
                marketplace_path.parent == root or (marketplace_path.parent / ".codex-plugin" / "plugin.json").exists()
            ):
                package_root = marketplace_path.parent
            if package_root is None:
                continue
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.CODEX,
                    package_kind="marketplace",
                    root_path=package_root,
                    manifest_path=marketplace_path,
                    detection_reason="found Codex marketplace manifest",
                )
            )
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        manifest = _load_json(candidate.manifest_path) if candidate.manifest_path else {}
        skills_path = manifest.get("skills")
        if candidate.package_kind == "single-plugin":
            # Preserve declarations in the capability snapshot even if the host ignores them.
            skills_path = codex_skill_path(candidate.root_path, skills_path) or skills_path
        components: dict[str, tuple[str, ...]] = {}
        if isinstance(skills_path, str) and skills_path.strip():
            components["skills"] = (skills_path,)
        raw_name = manifest.get("name")
        raw_version = manifest.get("version")
        return NormalizedPackage(
            ecosystem=Ecosystem.CODEX,
            package_kind=candidate.package_kind,
            root_path=candidate.root_path,
            manifest_path=candidate.manifest_path,
            name=raw_name if isinstance(raw_name, str) else None,
            version=raw_version if isinstance(raw_version, str) else None,
            metadata={
                key: value
                for key in ("description", "license", "homepage", "repository")
                if isinstance((value := manifest.get(key)), str)
            },
            components=components,
            raw_manifest=manifest,
        )
