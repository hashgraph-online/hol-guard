"""Read direct package declarations without executing a resolver or retaining raw references."""

from __future__ import annotations

import hmac
import importlib
import json
import re
import secrets
import sys
import time
from collections.abc import Callable, Iterator
from itertools import groupby
from pathlib import Path
from typing import TypeGuard, cast

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .guard.mdm.runtime_request import runtime_answer
from .models import DependencyDeclaration, ScanResult
from .path_support import path_entry_exists, read_text_file_within_root

_TOML = importlib.import_module("tomllib" if sys.version_info >= (3, 11) else "tomli")
_TOML_LOADS = cast(Callable[[str], object], vars(_TOML)["loads"])
_JSON_LOADS = cast(Callable[[str], object], json.loads)
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_DECLARATIONS = 128
_MAX_REFERENCE_LENGTH = 1024
_FEATURE = "native-dependency-declarations-v1"
_SCHEMA = "guard.dependency-declarations.v1"
_MAX_WIRE_BYTES = 4 * 1024 * 1024
_MAX_REPLY_BYTES = 32 * 1024
# At most 100 ASCII bytes per allowlisted row, including its separator.
# Keep each frame below the v1 native 48,000-row / 4 MiB ceilings.
_MAX_TOKEN_ROWS = 40_000
# One parsed declaration consumes at least 3 source bytes (a quoted
# one-character value); only two bounded manifests are accepted. Every
# nonfinal frame holds more than 39,996 rows (at most four scopes per identity).
_MAX_SCAN_TOKEN_ROWS = (2 * _MAX_MANIFEST_BYTES) // 3
_MAX_WIRE_FRAMES = 18
_ECOSYSTEMS = frozenset({"npm", "pypi"})
_SCOPES = frozenset({"development", "optional", "peer", "runtime"})
_NPM_SCOPES = {
    "dependencies": "runtime",
    "devDependencies": "development",
    "optionalDependencies": "optional",
    "peerDependencies": "peer",
}
_ManifestEntry = tuple[str, str, str]


def _object(value: object) -> dict[str, object] | None:
    return cast(dict[str, object], value) if isinstance(value, dict) else None


def _bounded_reference(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= _MAX_REFERENCE_LENGTH


def _entry(ecosystem: str, scope: str, identity: list[object]) -> _ManifestEntry:
    return ecosystem, json.dumps(identity, separators=(",", ":"), ensure_ascii=True), scope


def _npm_declarations(document: dict[str, object]) -> tuple[set[_ManifestEntry], bool]:
    declarations: set[_ManifestEntry] = set()
    incomplete = False
    for field, scope in _NPM_SCOPES.items():
        entries = _object(document.get(field, {}))
        if entries is None:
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
    tool = _object(document.get("tool")) or {}
    poetry = _object(tool.get("poetry"))
    if poetry is None:
        return False
    dependencies = _object(poetry.get("dependencies", {}))
    if dependencies is None or dependencies.keys() - {"python"} or poetry.get("dev-dependencies"):
        return True
    groups = _object(poetry.get("group", {}))
    if groups is None:
        return True
    for raw_group in groups.values():
        group = _object(raw_group)
        if group is None or group.get("dependencies") or group.get("include-groups"):
            return True
    return False


def _python_declarations(document: dict[str, object]) -> tuple[set[_ManifestEntry], bool]:
    project = _object(document.get("project", {}))
    if project is None:
        return set(), True

    dynamic = project.get("dynamic", [])
    incomplete = (
        _poetry_dependencies_present(document)
        or not isinstance(dynamic, list)
        or any(name in cast(list[object], dynamic) for name in ("dependencies", "optional-dependencies"))
    )
    groups: list[tuple[str, object]] = [("runtime", project.get("dependencies", []))]
    for scope, table in (
        ("optional", project.get("optional-dependencies", {})),
        ("development", document.get("dependency-groups", {})),
    ):
        group_table = _object(table)
        if group_table is not None:
            groups.extend((scope, entries) for entries in group_table.values())
        else:
            incomplete = True

    declarations: set[_ManifestEntry] = set()
    for scope, entries in groups:
        if not isinstance(entries, list):
            incomplete = True
            continue
        for value in cast(list[object], entries):
            # Each named group has already been visited. An include is not a separate dependency.
            include = _object(value)
            if scope == "development" and include is not None and set(include) == {"include-group"}:
                incomplete |= not _bounded_reference(include["include-group"])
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


def _manifest_facts(root: Path) -> tuple[tuple[set[_ManifestEntry], bool], ...]:
    facts: list[tuple[set[_ManifestEntry], bool]] = []
    for filename, load, extract in (
        ("package.json", _JSON_LOADS, _npm_declarations),
        ("pyproject.toml", _TOML_LOADS, _python_declarations),
    ):
        manifest = root / filename
        if not path_entry_exists(manifest):
            continue
        try:
            document = _object(load(read_text_file_within_root(root, manifest, max_bytes=_MAX_MANIFEST_BYTES)))
            if document is None:
                raise ValueError("Package manifest must be an object")
            facts.append(extract(document))
        except (OSError, ValueError, RuntimeError):
            facts.append((set(), True))
    return tuple(facts)


def _compatibility_projection(
    facts: tuple[tuple[set[_ManifestEntry], bool], ...],
) -> tuple[tuple[DependencyDeclaration, ...], bool]:
    scopes_by_dependency: dict[tuple[str, str], set[str]] = {}
    for entries, _incomplete in facts:
        for ecosystem, identity, scope in entries:
            scopes_by_dependency.setdefault((ecosystem, identity), set()).add(scope)
    declarations = [
        DependencyDeclaration(ecosystem, tuple(sorted(scopes)))
        for (ecosystem, _), scopes in scopes_by_dependency.items()
    ]
    return (
        tuple(sorted(declarations)[:_MAX_DECLARATIONS]),
        any(incomplete for _, incomplete in facts) or len(declarations) > _MAX_DECLARATIONS,
    )


def _request_frames(facts: tuple[tuple[set[_ManifestEntry], bool], ...], deadline: float) -> Iterator[str]:
    entries_count = sum(len(entries) for entries, _ in facts)
    if entries_count > _MAX_SCAN_TOKEN_ROWS:
        raise ValueError("dependency projection row budget exceeded")
    # One key for the whole projection. Sorting already-keyed rows reveals no raw
    # lexical order. Whole identities are moved together; only Rust unions scopes.
    key = secrets.token_bytes(32)
    token_rows: list[_ManifestEntry] = []
    for entries, _ in facts:
        for ecosystem, identity, scope in entries:
            if len(token_rows) % 1024 == 0 and time.monotonic() >= deadline:
                raise ValueError("dependency projection deadline exceeded")
            token_rows.append((ecosystem, hmac.digest(key, identity.encode("ascii"), "sha256").hex(), scope))
    token_rows.sort()
    incomplete = any(flag for _, flag in facts)
    chunk: list[_ManifestEntry] = []
    frame_count = 0

    def encode(entries: list[_ManifestEntry]) -> str:
        nonlocal frame_count
        frame_count += 1
        if frame_count > _MAX_WIRE_FRAMES or time.monotonic() >= deadline:
            raise ValueError("dependency projection frame budget exceeded")
        wire = json.dumps(
            {"schema": _SCHEMA, "manifests": [{"incomplete": incomplete, "entries": entries}]},
            separators=(",", ":"),
        )
        if len(wire) > _MAX_WIRE_BYTES:
            raise ValueError("dependency projection frame exceeded the native wire limit")
        return wire

    for _, matching in groupby(token_rows, key=lambda row: row[:2]):
        identity_rows = list(matching)
        if len(identity_rows) > _MAX_TOKEN_ROWS:
            raise ValueError("dependency projection identity row budget exceeded")
        if len(chunk) + len(identity_rows) > _MAX_TOKEN_ROWS:
            yield encode(chunk)
            chunk = []
        chunk.extend(identity_rows)
    # Empty or unreadable manifests still carry an incomplete bit.
    yield encode(chunk)


def _read_response(reply: dict[str, object]) -> tuple[tuple[DependencyDeclaration, ...], bool] | None:
    if set(reply) != {"schema", "declarations", "incomplete"} or reply["schema"] != _SCHEMA:
        return None
    entries = reply["declarations"]
    incomplete = reply["incomplete"]
    if not isinstance(entries, list) or type(incomplete) is not bool:
        return None
    rows = cast(list[object], entries)
    if len(rows) > _MAX_DECLARATIONS:
        return None
    declarations: list[DependencyDeclaration] = []
    for row in rows:
        if not isinstance(row, list):
            return None
        values = cast(list[object], row)
        if len(values) != 2:
            return None
        ecosystem, scopes = values
        if not isinstance(ecosystem, str) or ecosystem not in _ECOSYSTEMS or not isinstance(scopes, list):
            return None
        scope_values = cast(list[object], scopes)
        if not scope_values or not all(isinstance(scope, str) and scope in _SCOPES for scope in scope_values):
            return None
        ordered = tuple(cast(list[str], scopes))
        if tuple(sorted(set(ordered))) != ordered:
            return None
        declarations.append(DependencyDeclaration(ecosystem, ordered))
    if sorted(declarations) != declarations:
        return None
    return tuple(declarations), incomplete


def read_dependency_declarations(root: Path) -> tuple[tuple[DependencyDeclaration, ...], bool]:
    """Return redacted declarations and whether some manifest evidence was unavailable."""
    declarations, incomplete, _ = dependency_evidence(root)
    return declarations, incomplete


def _reference_kind(ecosystem: str, identity: str) -> str:
    fields = json.loads(identity)
    if ecosystem == "pypi":
        reference = fields[3]
        if reference is None:
            specs = fields[2]
            return "exact" if len(specs) == 1 and re.fullmatch(r"==[^=*)]+", specs[0]) else "other"
    else:
        reference = fields[1]
        if re.fullmatch(r"v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", reference):
            return "exact"
    value = reference.lower()
    if value.startswith(("file:", "link:", "workspace:", "./", "../", "/", "~/")):
        return "local"
    if (
        ecosystem == "pypi"
        or value.startswith(("http:", "https:", "git:", "git+", "ssh:", "github:", "gitlab:", "bitbucket:"))
        or re.fullmatch(r"[\w.-]+/[\w.-]+(?:#.*)?", value)
    ):
        return "direct"
    return "other"


def dependency_evidence(root: Path) -> tuple[tuple[DependencyDeclaration, ...], bool, tuple[str, ...] | None]:
    """Count each declared scope once, using the same bounded read as the graph."""
    facts = _manifest_facts(root)
    rows, incomplete = _project_declarations(facts)
    if incomplete or not facts or any(missing for _, missing in facts):
        return rows, incomplete, None
    entries = {entry for group, _ in facts for entry in group}
    if len(entries) != sum(len(row.scopes) for row in rows):
        return rows, incomplete, None
    return rows, False, tuple(sorted(_reference_kind(eco, identity) for eco, identity, _ in entries))


def dependency_source_counts(result: ScanResult) -> dict[str, int] | None:
    """A mixed scan may include the same package in its root and child results."""
    seen: dict[tuple[str | None, ...], tuple[str, ...]] = {}
    for scan in (result, *result.plugin_results):
        for package in scan.packages:
            if package.dependencies_incomplete:
                return None
            kinds = package.dependency_sources or ()
            if len(kinds) != sum(len(row.scopes) for row in package.dependencies):
                return None
            key = (
                package.ecosystem,
                package.package_kind,
                package.root_path,
                package.manifest_path,
                package.marketplace_manifest_path,
                package.marketplace_entry_name,
            )
            if seen.setdefault(key, kinds) != kinds:
                return None
    sources = [kind for kinds in seen.values() for kind in kinds]
    counts = {kind: sources.count(kind) for kind in ("local", "direct", "exact", "other")}
    return counts if 0 < len(sources) == sum(counts.values()) <= 1023 else None


def _project_declarations(
    facts: tuple[tuple[set[_ManifestEntry], bool], ...],
) -> tuple[tuple[DependencyDeclaration, ...], bool]:
    if not facts:
        return (), False
    selected = False
    deadline = time.monotonic() + 5.0
    frames = _request_frames(facts, deadline)

    def prepare() -> str | None:
        nonlocal selected
        selected = True
        if _MAX_TOKEN_ROWS <= 0:
            return None
        return next(frames)

    def mark_dispatched() -> None:
        nonlocal selected
        selected = True

    def project(request: Callable[[], str | None]) -> dict[str, object] | None:
        return runtime_answer(
            _FEATURE,
            "dependency-declarations",
            request,
            output_limit=_MAX_REPLY_BYTES,
            deadline=deadline,
            on_dispatch=mark_dispatched,
        )

    try:
        reply = project(prepare)
        if reply is None and not selected:
            return _compatibility_projection(facts)
        declarations: list[DependencyDeclaration] = []
        incomplete = False
        while reply is not None:
            projection = _read_response(reply)
            if projection is None:
                break
            rows, partial_incomplete = projection
            # No discarded local row can outrank that frame's first 128
            # globally. Keep multiplicity: distinct identities can look equal
            # after redaction, and the public graph counts them separately.
            incomplete |= partial_incomplete or len(declarations) + len(rows) > _MAX_DECLARATIONS
            declarations = sorted([*declarations, *rows])[:_MAX_DECLARATIONS]

            wire = next(frames, None)
            if wire is None:
                return tuple(declarations), incomplete
            reply = project(lambda wire=wire: wire)
    except (OSError, RuntimeError, ValueError):
        return (), True
    return (), True
