"""Read direct package declarations without executing a resolver or retaining raw references."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import TypeGuard

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .models import DependencyDeclaration
from .path_support import path_entry_exists, read_text_file_within_root

_TOML = importlib.import_module("tomllib" if sys.version_info >= (3, 11) else "tomli")
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_DECLARATIONS = 128
_MAX_REFERENCE_LENGTH = 1024
_NPM_SCOPES = {
    "dependencies": "runtime",
    "devDependencies": "development",
    "optionalDependencies": "optional",
    "peerDependencies": "peer",
}
_ManifestEntry = tuple[str, str, str]


def _bounded_reference(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= _MAX_REFERENCE_LENGTH


def _entry(ecosystem: str, scope: str, identity: list[object]) -> _ManifestEntry:
    return ecosystem, json.dumps(identity, separators=(",", ":"), ensure_ascii=True), scope


def _npm_declarations(document: dict[str, object]) -> tuple[set[_ManifestEntry], bool]:
    declarations = set()
    incomplete = False
    for field, scope in _NPM_SCOPES.items():
        entries = document.get(field, {})
        if not isinstance(entries, dict):
            incomplete = True
            continue
        for name, requirement in entries.items():
            if _bounded_reference(name) and isinstance(requirement, str) and len(requirement) <= _MAX_REFERENCE_LENGTH:
                # npm treats an empty version range as a wildcard.
                declarations.add(_entry("npm", scope, [name, requirement.strip() or "*"]))
            else:
                incomplete = True
    return declarations, incomplete


def _poetry_dependencies_present(document: dict[str, object]) -> bool:
    tool = document.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if not isinstance(poetry, dict):
        return False
    dependencies = poetry.get("dependencies", {})
    if not isinstance(dependencies, dict) or dependencies.keys() - {"python"} or poetry.get("dev-dependencies"):
        return True
    groups = poetry.get("group", {})
    return not isinstance(groups, dict) or any(
        not isinstance(group, dict) or group.get("dependencies") or group.get("include-groups")
        for group in groups.values()
    )


def _python_declarations(document: dict[str, object]) -> tuple[set[_ManifestEntry], bool]:
    project = document.get("project", {})
    if not isinstance(project, dict):
        return set(), True

    dynamic = project.get("dynamic", [])
    incomplete = (
        _poetry_dependencies_present(document)
        or not isinstance(dynamic, list)
        or any(name in dynamic for name in ("dependencies", "optional-dependencies"))
    )
    groups = [("runtime", project.get("dependencies", []))]
    for scope, table in (
        ("optional", project.get("optional-dependencies", {})),
        ("development", document.get("dependency-groups", {})),
    ):
        if isinstance(table, dict):
            groups.extend((scope, entries) for entries in table.values())
        else:
            incomplete = True

    declarations = set()
    for scope, entries in groups:
        if not isinstance(entries, list):
            incomplete = True
            continue
        for value in entries:
            # Each named group has already been visited. An include is not a separate dependency.
            if scope == "development" and isinstance(value, dict) and set(value) == {"include-group"}:
                incomplete |= not _bounded_reference(value["include-group"])
                continue
            if not _bounded_reference(value):
                incomplete = True
                continue
            try:
                requirement = Requirement(value)
            except InvalidRequirement:
                incomplete = True
                continue
            declarations.add(
                _entry(
                    "pypi",
                    scope,
                    [
                        canonicalize_name(requirement.name),
                        sorted({canonicalize_name(extra) for extra in requirement.extras}),
                        sorted(str(specifier) for specifier in requirement.specifier),
                        requirement.url,
                        str(requirement.marker) if requirement.marker is not None else None,
                    ],
                )
            )
    return declarations, incomplete


def read_dependency_declarations(root: Path) -> tuple[tuple[DependencyDeclaration, ...], bool]:
    """Return redacted declarations and whether some manifest evidence was unavailable."""
    scopes_by_dependency: dict[tuple[str, str], set[str]] = {}
    incomplete = False
    for filename, load, extract in (
        ("package.json", json.loads, _npm_declarations),
        ("pyproject.toml", _TOML.loads, _python_declarations),
    ):
        manifest = root / filename
        if not path_entry_exists(manifest):
            continue
        try:
            document = load(read_text_file_within_root(root, manifest, max_bytes=_MAX_MANIFEST_BYTES))
            if not isinstance(document, dict):
                raise ValueError("Package manifest must be an object")
            entries, input_incomplete = extract(document)
        except (OSError, ValueError, RuntimeError):
            incomplete = True
            continue
        for ecosystem, identity, scope in entries:
            scopes_by_dependency.setdefault((ecosystem, identity), set()).add(scope)
        incomplete |= input_incomplete

    # Use the private identity only for local deduplication. Output order and IDs depend on the
    # public shapes, so a guessed name or requirement cannot confirm a particular dependency.
    declarations = [
        DependencyDeclaration(ecosystem, tuple(sorted(scopes)))
        for (ecosystem, _), scopes in scopes_by_dependency.items()
    ]
    return tuple(sorted(declarations)[:_MAX_DECLARATIONS]), incomplete or len(declarations) > _MAX_DECLARATIONS
