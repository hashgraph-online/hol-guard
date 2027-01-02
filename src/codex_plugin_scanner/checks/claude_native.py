"""Bounded local observations for the native Claude category.

Only shape facts and local string slot indices cross the subprocess boundary.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import cast

from ..ecosystems.types import NormalizedPackage
from ..models import CheckResult
from .category_native import CheckContract, NativeCategoryValidationError
from .category_observed_binding import require_observed_checks
from .category_page import run_paged_category
from .claude_category_binding import claude_bindings
from .claude_chunked import _FACTS, _GROUPS, _fact_count, project_shared
from .claude_observations import ClaudeObservation, ComponentsObservation, observe_components
from .claude_package_chunked import project_package

_PATH_FIELDS = ("path", "pluginPath", "directory")


class _UnsupportedError(Exception):
    """The old implementation can represent an input outside the wire cap."""


class _Slots:
    def __init__(self) -> None:
        self.values: list[str] = []
        self.indices: dict[str, int] = {}

    def add(self, value: str) -> int:
        if value not in self.indices:
            self.indices[value] = len(self.values)
            self.values.append(value)
        return self.indices[value]


def _path_shapes(value: object) -> list[dict[str, object]]:
    """Observe paths in historical depth-first order without recursive stack growth."""
    rows: list[dict[str, object]] = []
    # Enter and leave markers retain ancestor identity without rejecting
    # shared-but-acyclic containers. JSON manifests are normally acyclic.
    pending = [(False, None, value)]
    active: set[int] = set()
    while pending:
        leaving, key, item = pending.pop()
        if leaving:
            active.remove(id(item))
            continue
        if key in _PATH_FIELDS and isinstance(item, str):
            if not item:
                shape = "empty"
            elif item.startswith("./"):
                shape = "relative"
            else:
                shape = "other"
            rows.append({"field": key, "shape": shape})
        if isinstance(item, (dict, list)):
            identity = id(item)
            if identity in active:
                raise RecursionError("Cyclic Claude manifest")
            active.add(identity)
            pending.append((True, None, item))
            entries = item.items() if isinstance(item, dict) else ((None, v) for v in item)
            pending.extend((False, k, v) for k, v in reversed(list(entries)))
    return rows


def _label(path: Path, package: NormalizedPackage) -> str:
    return str(path.relative_to(package.root_path)) if path.is_relative_to(package.root_path) else str(path)


def _manifest_facts(package: NormalizedPackage, slots: _Slots) -> dict[str, object]:
    manifest = package.raw_manifest
    marketplace = package.package_kind == "marketplace"
    entry = package.manifest_entry_index
    if entry is not None and (type(entry) is not int or not 0 <= entry <= 2**32 - 1):
        raise _UnsupportedError
    marketplace_path = package.marketplace_manifest_path
    name = manifest.get("name")
    version = "absent"
    if "version" in manifest:
        version = "text" if isinstance(manifest["version"], str) else "other"
    plugins = manifest.get("plugins")
    strict_rows: list[str] | None = None
    if marketplace and isinstance(plugins, list):
        strict_rows = []
        for plugin in cast(list[object], plugins):
            if not isinstance(plugin, dict) or "strict" not in plugin:
                strict_rows.append("absent")
            else:
                strict_rows.append("bool" if isinstance(plugin.get("strict"), bool) else "other")
    entry_facts: dict[str, object] | None = None
    if not marketplace and marketplace_path is not None and entry is not None:
        conflicts = package.marketplace_conflicting_components
        entry_facts = {
            "index": entry,
            "location": slots.add(_label(marketplace_path, package)),
            "conflicts": slots.add(", ".join(conflicts)) if conflicts else None,
            "hooks_invalid": package.marketplace_hooks_invalid,
        }
    manifest_label = ".claude-plugin/marketplace.json" if marketplace else ".claude-plugin/plugin.json"
    if package.manifest_path is not None:
        manifest_label = _label(package.manifest_path, package)
    return {
        "manifest_location": slots.add(manifest_label),
        "marketplace_location": slots.add(".claude-plugin/marketplace.json"),
        "marketplace": marketplace,
        "name_nonempty_text": isinstance(name, str) and bool(name.strip()),
        "version_shape": version,
        "entry_suffix": entry if entry is not None and package.manifest_path == marketplace_path else None,
        "entry": entry_facts,
        "root_strict_present": "strict" in manifest if marketplace else False,
        "plugins_strict": strict_rows,
        "paths": _path_shapes(manifest),
    }


def _component_facts(observed: ComponentsObservation, slots: _Slots) -> dict[str, object]:
    hooks = [
        {"location": slots.add(hook.location), "shape": hook.shape, "events": hook.events, "arrays": hook.arrays}
        for hook in observed.hooks
    ]
    skills = [
        {
            "location": slots.add(skill.location),
            "read": skill.read,
            "opening": skill.opening,
            "closing": skill.closing,
            "name": skill.name,
            "description": skill.description,
        }
        for skill in observed.skills
    ]
    return {
        "default_unchecked": observed.default_unchecked,
        "default_location": slots.add("hooks/hooks.json"),
        "hooks": hooks,
        "skills": skills,
    }


def prepare_claude_facts(
    packages: Sequence[NormalizedPackage],
    *,
    include_components: bool,
    shared: bool,
    observations: list[ClaudeObservation] | None = None,
) -> tuple[dict[str, object], Sequence[str]] | None:
    if not packages or (not shared and len(packages) != 1):
        return None
    if shared and len({package.package_kind == "marketplace" for package in packages}) != 1:
        # The original strict zip raises for a mixed four/five-check group.
        return None
    slots = _Slots()
    try:
        rows = [_manifest_facts(package, slots) for package in packages]
    except _UnsupportedError:
        return None
    # Observe each listed filesystem fact only once.
    # Observe each package once, in legacy package/manifest/hooks/skills order.
    for package, facts in zip(packages, rows, strict=True):
        exists = package.manifest_path is not None and package.manifest_path.exists()
        components = (
            observe_components(package) if include_components and package.package_kind != "marketplace" else None
        )
        facts["exists"] = exists
        facts["components"] = _component_facts(components, slots) if components is not None else None
        if observations is not None:
            observations.append(ClaudeObservation(exists, components))
    return {"shared": shared, "packages": rows}, slots.values


def native_claude_checks(
    packages: Sequence[NormalizedPackage],
    *,
    include_components: bool,
    shared: bool,
) -> tuple[CheckResult, ...]:
    marketplace = bool(packages) and packages[0].package_kind == "marketplace"
    contracts = (
        CheckContract("Claude manifest exists", 4, {"CLAUDE_MANIFEST_MISSING": "medium"}),
        CheckContract(
            "Claude manifest fields",
            5,
            {"CLAUDE_VERSION_INVALID_TYPE": "medium", "CLAUDE_FIELD_MISSING_NAME": "medium"},
        ),
        CheckContract(
            "Claude marketplace structure",
            4 if marketplace else 0,
            {
                "CLAUDE_MARKETPLACE_COMPONENTS_CONFLICT": "medium",
                "CLAUDE_MARKETPLACE_HOOKS_INVALID": "medium",
                "CLAUDE_MARKETPLACE_STRICT_INVALID": "medium",
                "CLAUDE_MARKETPLACE_PLUGINS_MISSING": "medium",
            },
            applicable=True if marketplace else None,
        ),
        CheckContract("Claude custom paths are relative", 4, {"CLAUDE_PATH_NOT_RELATIVE": "low"}),
    )
    if include_components and not marketplace:
        contracts += (
            CheckContract(
                "Claude hooks and skills are parseable",
                5,
                {
                    "CLAUDE_HOOKS_UNCHECKED": "info",
                    "CLAUDE_HOOKS_INVALID": "medium",
                    "CLAUDE_SKILL_UNCHECKED": "info",
                    "CLAUDE_SKILL_FRONTMATTER_INVALID": "low",
                },
                incomplete_rules=frozenset({"CLAUDE_HOOKS_UNCHECKED", "CLAUDE_SKILL_UNCHECKED"}),
            ),
        )
    prepared = prepare_claude_facts(packages, include_components=include_components, shared=shared)
    if prepared is None:
        raise NativeCategoryValidationError("Claude category observation exceeds native transport bounds.")
    facts, slots = prepared
    package_facts = cast(list[dict[str, object]], facts["packages"])
    oversized = len(package_facts) > _GROUPS or sum(_fact_count(row) for row in package_facts) > _FACTS
    if shared and oversized:
        result = project_shared(facts, slots, contracts)
    elif oversized:
        result = project_package(package_facts[0], slots, contracts)
    else:
        result = run_paged_category("claude", facts, slots, contracts)
    require_observed_checks(result, claude_bindings(facts, slots))
    return result
