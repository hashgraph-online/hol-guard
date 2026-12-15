"""Gemini CLI ecosystem adapter."""

from __future__ import annotations

import json
from pathlib import Path

from ..path_support import path_entry_exists, read_text_file_within_root
from ._json_support import load_json_object
from .base import iter_safe_recursive_files
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_load_json = load_json_object
HOOKS_CONFIG = "hooks/hooks.json"
_HOOK_EVENTS = frozenset(
    {
        "AfterAgent",
        "AfterModel",
        "AfterTool",
        "BeforeAgent",
        "BeforeModel",
        "BeforeTool",
        "BeforeToolSelection",
        "Notification",
        "PreCompress",
        "SessionEnd",
        "SessionStart",
    }
)


def _extension_hook_events(root: Path, path: Path) -> tuple[tuple[str, ...], bool]:
    try:
        if path.parent.is_symlink():
            return (), False
        config = json.loads(read_text_file_within_root(root, path))
    except (OSError, ValueError, RecursionError):
        return (), False
    if not isinstance(config, dict) or not isinstance(hooks := config.get("hooks"), dict):
        return (), False

    events: set[str] = set()
    complete = True
    for event, groups in hooks.items():
        if event not in _HOOK_EVENTS or not isinstance(groups, list):
            complete = False
            continue
        for group in groups:
            if not isinstance(group, dict) or not isinstance(commands := group.get("hooks"), list):
                complete = False
                continue
            if not isinstance(group.get("matcher", ""), str) or not isinstance(group.get("sequential", False), bool):
                complete = False
            for hook in commands:
                if (
                    not isinstance(hook, dict)
                    or hook.get("type") != "command"
                    or not isinstance(command := hook.get("command"), str)
                    or not command.strip()
                ):
                    complete = False
                    continue
                events.add(event)
    return tuple(sorted(events)), complete


class GeminiAdapter:
    """Adapter for Gemini CLI extensions."""

    ecosystem_id = Ecosystem.GEMINI

    def detect(self, root: Path) -> list[PackageCandidate]:
        candidates: list[PackageCandidate] = []
        for manifest_path in iter_safe_recursive_files(root, root, "gemini-extension.json"):
            candidates.append(
                PackageCandidate(
                    ecosystem=Ecosystem.GEMINI,
                    package_kind="extension",
                    root_path=manifest_path.parent,
                    manifest_path=manifest_path,
                    detection_reason="found gemini-extension.json",
                )
            )
        return candidates

    def parse(self, candidate: PackageCandidate) -> NormalizedPackage:
        manifest = _load_json(candidate.manifest_path) if candidate.manifest_path else {}
        root = candidate.root_path
        commands_dir = root / "commands"
        components: dict[str, tuple[str, ...]] = {}
        if commands_dir.is_dir():
            components["commands"] = tuple(
                str(path.relative_to(root)) for path in iter_safe_recursive_files(root, commands_dir, "*.toml")
            )
        mcp_servers = manifest.get("mcpServers")
        if isinstance(mcp_servers, dict):
            components["mcp_servers"] = tuple(sorted(str(key) for key in mcp_servers))
        context_file = manifest.get("contextFileName")
        if isinstance(context_file, str) and context_file.strip():
            components["context_files"] = (context_file,)
        hook_events: tuple[str, ...] = ()
        hooks_path = root / HOOKS_CONFIG
        metadata = {key: value for key in ("description", "publisher") if isinstance((value := manifest.get(key)), str)}
        if hooks_path.parent.is_symlink():
            metadata["hooks_incomplete"] = "true"
        elif path_entry_exists(hooks_path):
            components["hooks"] = (HOOKS_CONFIG,)
            hook_events, complete = _extension_hook_events(root, hooks_path)
            if not complete:
                metadata["hooks_incomplete"] = "true"
        raw_name = manifest.get("name")
        raw_version = manifest.get("version")

        return NormalizedPackage(
            ecosystem=Ecosystem.GEMINI,
            package_kind=candidate.package_kind,
            root_path=root,
            manifest_path=candidate.manifest_path,
            name=raw_name if isinstance(raw_name, str) else None,
            version=raw_version if isinstance(raw_version, str) else None,
            metadata=metadata,
            components=components,
            raw_manifest=manifest,
            component_manifests=({"hooks": hook_events},) if hook_events else (),
        )
