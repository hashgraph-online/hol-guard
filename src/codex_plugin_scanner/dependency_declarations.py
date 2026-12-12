"""Read direct package declarations without executing a resolver or retaining raw references."""

from __future__ import annotations

import hashlib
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


def _bounded_reference(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= _MAX_REFERENCE_LENGTH


def _declaration(ecosystem: str, scope: str, identity: list[object]) -> DependencyDeclaration:
    payload = json.dumps([ecosystem, *identity], separators=(",", ":"), ensure_ascii=True)
    return DependencyDeclaration(ecosystem, hashlib.sha256(payload.encode()).hexdigest(), scope)


def _npm_declarations(document: dict) -> tuple[set[DependencyDeclaration], bool]:
    declarations = set()
    incomplete = False
    for field, scope in _NPM_SCOPES.items():
        entries = document.get(field, {})
        if not isinstance(entries, dict):
            incomplete = True
            continue
        for name, requirement in entries.items():
            if _bounded_reference(name) and _bounded_reference(requirement):
                declarations.add(_declaration("npm", scope, [name, requirement.strip()]))
            else:
                incomplete = True
    return declarations, incomplete


def _python_declarations(document: dict) -> tuple[set[DependencyDeclaration], bool]:
    project = document.get("project", {})
    if not isinstance(project, dict):
        return set(), True

    dynamic = project.get("dynamic", [])
    incomplete = not isinstance(dynamic, list) or any(
        name in dynamic for name in ("dependencies", "optional-dependencies")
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
                _declaration(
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
    declarations: set[DependencyDeclaration] = set()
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
        declarations.update(entries)
        incomplete |= input_incomplete

    return tuple(sorted(declarations)[:_MAX_DECLARATIONS]), incomplete or len(declarations) > _MAX_DECLARATIONS
