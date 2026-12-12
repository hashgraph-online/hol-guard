#!/usr/bin/env python3
"""Prove that decision-critical hook I/O is owned by the native runtime.

The hook transport is Python, but source bytes, path classification, file
identity, and content equivalence are Rust responsibilities.  This gate keeps
the boundary executable: it inventories synchronous Python I/O and hashes,
walks the supported hook call graph, and rejects a new Python operation on a
native decision branch.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

if __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.rust_io_ownership_cache import analysis_cache
from scripts.ci.rust_io_ownership_cache import parsed_module as _parsed_module
from scripts.ci.rust_io_ownership_contract import capability_contract
from scripts.ci.rust_io_ownership_policy import (
    _ARCHIVE_MODULES,
    _ASYNC_POLICY_PATHS,
    _COMPATIBILITY_PATHS,
    _DECODE_FUNCTIONS,
    _EQUIVALENCE_FUNCTIONS,
    _FS_FUNCTIONS,
    _FS_METHODS,
    _HASH_FUNCTIONS,
    _PENDING_AUTHORITY_PATHS,
    _PERSISTENCE_ONLY_PATHS,
    _PERSISTENCE_PATH_PREFIXES,
    _PRESENTATION_PATHS,
    _SERVICE_PATHS,
    _TRANSPORT_AUTHORITY_PATHS,
    _TRANSPORT_DECODE_PATHS,
    _TRANSPORT_ENCODE_OPERATIONS,
    _TRANSPORT_IDENTITY_PATHS,
    _TRANSPORT_INTEGRITY_PATHS,
    COMPATIBILITY_MODES,
    NATIVE_MODES,
    SCHEMA,
)
from scripts.ci.rust_io_ownership_resolver import (
    FunctionIndex,
    FunctionRecordLike,
    _import_target_path,
    resolve_call,
)


@dataclass(frozen=True, slots=True)
class RootSpec:
    path: str
    name: str
    class_name: str | None = None


@dataclass(frozen=True, slots=True)
class FunctionRecord:
    path: str
    name: str
    qualname: str
    node: ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True, slots=True)
class IoObservation:
    path: str
    line: int
    operation: str
    kind: str
    category: str
    reachable: bool


# `_branch_failures` asserts the shape of this one, so name it instead of reaching
# for a position in ROOTS that a later entry point can quietly take over.
HOOK_WORKER_ROOT: Final = RootSpec(
    "src/codex_plugin_scanner/guard/hook_review/hook_worker.py",
    "review_http_payload",
    "HookWorker",
)

ROOTS: Final = (
    HOOK_WORKER_ROOT,
    # The CLI command is where a harness hook invocation enters Guard, so the walk
    # starts one level above `route_native_hook`: harness resolution and payload
    # loading run before any native call and were outside the gate until now.
    RootSpec(
        "src/codex_plugin_scanner/guard/cli/commands_hook.py",
        "_run_guard_hook_command",
    ),
    RootSpec("src/codex_plugin_scanner/guard/native_hook_edge.py", "review_raw_hook_native"),
    RootSpec("src/codex_plugin_scanner/guard/native_resident_client.py", "native_resident_client_request"),
    RootSpec("src/codex_plugin_scanner/guard/cli/commands_hook_native_authority.py", "try_native_hook_authority"),
    RootSpec("src/codex_plugin_scanner/guard/cli/commands_hook_native_authority.py", "route_native_hook"),
)


def _relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _call_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _attribute_chain(value: ast.AST) -> tuple[str, ...]:
    if isinstance(value, ast.Name):
        return (value.id,)
    if isinstance(value, ast.Attribute):
        return (*_attribute_chain(value.value), value.attr)
    return ()


def _functions(tree: ast.AST, path: str) -> Iterable[FunctionRecord]:
    def visit(body: list[ast.stmt], prefix: str = "") -> Iterable[FunctionRecord]:
        for item in body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = f"{prefix}.{item.name}" if prefix else item.name
                yield FunctionRecord(path, item.name, qualname, item)
                yield from visit(item.body, qualname)
            elif isinstance(item, ast.ClassDef):
                class_prefix = f"{prefix}.{item.name}" if prefix else item.name
                yield from visit(item.body, class_prefix)

    if isinstance(tree, ast.Module):
        yield from visit(tree.body)


def _function_map(root: Path) -> dict[tuple[str, str], list[FunctionRecord]]:
    result: dict[tuple[str, str], list[FunctionRecord]] = {}
    source_root = root / "src/codex_plugin_scanner/guard"
    for path in sorted(source_root.rglob("*.py")):
        relative = _relative(path, root)
        tree = _parsed_module(path)
        for record in _functions(tree, relative):
            result.setdefault((relative, record.name), []).append(record)
    return result


def _root_record(root: Path, spec: RootSpec, records: dict[tuple[str, str], list[FunctionRecord]]) -> FunctionRecord:
    candidates = records.get((spec.path, spec.name), [])
    if spec.class_name is not None:
        candidates = [item for item in candidates if item.qualname.startswith(f"{spec.class_name}.")]
    if len(candidates) != 1:
        raise RuntimeError(f"expected one {spec.class_name or 'module'}.{spec.name} in {root / spec.path}")
    return candidates[0]


def _calls(record: FunctionRecord) -> tuple[str, ...]:
    names: list[str] = []
    for node in ast.walk(record.node):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            names.append(node.func.id)
            continue
        if not isinstance(node.func, ast.Attribute):
            continue
        chain = _attribute_chain(node.func)
        if len(chain) == 2 and chain[0] in {"self", "cls"}:
            names.append(node.func.attr)
        elif len(chain) >= 2:
            # Keep qualified calls so the resolver can follow repository-module
            # aliases instead of silently dropping decision-critical helpers.
            names.append(".".join(chain))
    return tuple(names)


def _category(path: str, kind: str) -> str:
    if kind == "transport_encode":
        return "transport_encode"
    if path in _COMPATIBILITY_PATHS:
        return "compatibility_only"
    if path in _PERSISTENCE_ONLY_PATHS:
        return "persistence_only"
    if path in _TRANSPORT_IDENTITY_PATHS:
        return "transport_identity"
    if path in _TRANSPORT_DECODE_PATHS and kind == "decode":
        return "transport_decode"
    if path in _TRANSPORT_INTEGRITY_PATHS and kind == "hash":
        return "transport_integrity"
    if path in _TRANSPORT_AUTHORITY_PATHS and kind == "filesystem":
        return "transport_authority"
    if path in _ASYNC_POLICY_PATHS:
        return "asynchronous_policy"
    if path.startswith(_PERSISTENCE_PATH_PREFIXES):
        return "persistence_only"
    if path in _PRESENTATION_PATHS:
        return "approval_presentation"
    if path in _SERVICE_PATHS:
        return "python_service"
    if path in _PENDING_AUTHORITY_PATHS:
        return "pending_authority_migration"
    if kind in {"archive", "decode"}:
        return "unclassified_python_content_io"
    return "unclassified_python_io"


def _shadowed_names(root: Path, path: str, tree: ast.AST, record: FunctionRecord) -> frozenset[str]:
    """Names a sibling module's export was deliberately renamed to in scope.

    A bare call matches an operation by name alone, so
    `from .runtime_resolution import _redact_secrets as resolve` would
    otherwise be read as `Path.resolve`. A name qualifies only when all of
    these hold:

    - a relative import renames a sibling function to it, either at module
      level or inside this function, so a rename in one function never hides
      a real operation in another;
    - neither this function nor the module also binds it through an absolute
      import or a module-level definition, which would leave the call
      ambiguous;
    - the renamed function resolves in the repository and performs no
      operation of its own. A renamed hashing or filesystem helper keeps
      counting at every call site, as does a local wrapper such as
      `def sha256(...)` or an absolute `from hashlib import sha256`.
    """

    module_body = getattr(tree, "body", [])
    scope = [*module_body, *ast.walk(record.node)]
    rebound = {
        item.name for item in module_body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }
    for node in scope:
        if isinstance(node, ast.Import):
            rebound.update(alias.asname or alias.name.split(".", maxsplit=1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            rebound.update(alias.asname or alias.name for alias in node.names)
    names: set[str] = set()
    for node in scope:
        if not isinstance(node, ast.ImportFrom) or node.level == 0 or not node.module:
            continue
        target = _import_target_path(root, path, node)
        for alias in node.names:
            if alias.asname is None or alias.asname == alias.name or alias.asname in rebound:
                continue
            if target is not None and _performs_no_operation(root, target, alias.name):
                names.add(alias.asname)
    return frozenset(names)


def _performs_no_operation(root: Path, path: str, name: str) -> bool:
    candidates = [record for record in _functions(_parsed_module(root / path), path) if record.qualname == name]
    return len(candidates) == 1 and next(iter(_observations(candidates[0])), None) is None


def _is_hook_cli_transport_capture(record: FunctionRecord, node: ast.Call, chain: tuple[str, ...]) -> bool:
    if record.path != "src/codex_plugin_scanner/guard/cli/commands_support_hook_payload_loader.py":
        return False
    if record.qualname == "read_stdin_text":
        return chain in {("sys", "stdin", "read"), ("stream", "read"), ("raw", "decode")}
    if record.qualname != "read_hook_payload_text" or not isinstance(node.func, ast.Attribute):
        return False
    receiver = node.func.value
    # Only the explicit CLI event file is transport input. Source reference
    # and command content reads must still cross the Rust boundary.
    return (
        node.func.attr == "read_text"
        and isinstance(receiver, ast.Call)
        and _attribute_chain(receiver.func) == ("Path",)
        and len(receiver.args) == 1
        and _attribute_chain(receiver.args[0]) == ("event_file",)
    )


def _observations(record: FunctionRecord, shadowed: frozenset[str] = frozenset()) -> Iterable[IoObservation]:
    path = record.path
    if record.name in _EQUIVALENCE_FUNCTIONS:
        yield IoObservation(path, record.node.lineno, record.name, "equivalence", _category(path, "equivalence"), True)
    for node in ast.walk(record.node):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            chain = _attribute_chain(node.func)
            if isinstance(node.func, ast.Name) and name in shadowed:
                continue
            kind: str | None = None
            operation: str | None = None
            if (path, chain) in _TRANSPORT_ENCODE_OPERATIONS:
                kind, operation = "transport_encode", name
            elif chain and chain[0] in _ARCHIVE_MODULES:
                kind, operation = "archive", name
            elif name in _FS_FUNCTIONS or name in _FS_METHODS:
                kind, operation = "filesystem", name
            elif name in _HASH_FUNCTIONS or (chain and chain[-2:] == ("hashlib", name)):
                kind, operation = "hash", name
            elif name in _DECODE_FUNCTIONS:
                kind, operation = "decode", name
            elif name in _ARCHIVE_MODULES:
                kind, operation = "archive", name
            if kind is not None and operation is not None:
                category = (
                    "transport_identity"
                    if _is_hook_cli_transport_capture(record, node, chain)
                    else _category(path, kind)
                )
                yield IoObservation(path, node.lineno, operation, kind, category, True)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                module = alias.name.split(".", maxsplit=1)[0]
                if module in _ARCHIVE_MODULES:
                    yield IoObservation(path, node.lineno, module, "archive", _category(path, "archive"), True)
                elif module == "hashlib":
                    yield IoObservation(path, node.lineno, module, "hash", _category(path, "hash"), True)
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").split(".", maxsplit=1)[0]
            if module in _ARCHIVE_MODULES:
                yield IoObservation(path, node.lineno, module, "archive", _category(path, "archive"), True)
            elif module == "hashlib":
                yield IoObservation(path, node.lineno, module, "hash", _category(path, "hash"), True)


def _reachable_records(
    root: Path,
    records: dict[tuple[str, str], list[FunctionRecord]],
) -> tuple[FunctionRecord, ...]:
    pending = [_root_record(root, spec, records) for spec in ROOTS]
    records_view = FunctionIndex(cast(Mapping[tuple[str, str], list[FunctionRecordLike]], records))
    seen: set[tuple[str, str]] = set()
    result: list[FunctionRecord] = []
    while pending:
        record = pending.pop()
        identity = (record.path, record.qualname)
        if identity in seen:
            continue
        seen.add(identity)
        result.append(record)
        for name in _calls(record):
            resolved = resolve_call(root, cast(FunctionRecordLike, cast(object, record)), name, records_view)
            if resolved is not None:
                pending.append(cast(FunctionRecord, cast(object, resolved)))
    return tuple(result)


def _call_in(node: ast.AST, name: str) -> bool:
    return any(isinstance(child, ast.Call) and _call_name(child) == name for child in ast.walk(node))


def _call_in_branch(node: ast.If, name: str) -> bool:
    """Inspect only the guarded body, never the compatibility ``else``."""
    return any(
        isinstance(child, ast.Call) and _call_name(child) == name
        for statement in node.body
        for child in ast.walk(statement)
    )


def _native_branch(record: FunctionRecord, marker: str) -> ast.If | None:
    for node in ast.walk(record.node):
        if not isinstance(node, ast.If):
            continue
        names = {child.id for child in ast.walk(node.test) if isinstance(child, ast.Name)}
        constants = {child.value for child in ast.walk(node.test) if isinstance(child, ast.Constant)}
        if marker in names or marker in constants:
            return node
    return None


def _branch_failures(root: Path, records: dict[tuple[str, str], list[FunctionRecord]]) -> list[str]:
    failures: list[str] = []
    review = _root_record(root, HOOK_WORKER_ROOT, records)
    if not _call_in(review.node, "_review_native_edge"):
        failures.append("HookWorker.review_http_payload has no direct native edge return")
    elif any(
        _call_in(review.node, forbidden) for forbidden in ("load_guard_config", "review", "evaluate_source_file_ref")
    ):
        failures.append("HookWorker hook review reaches Python semantic evaluation")

    publisher_path = "src/codex_plugin_scanner/guard/native_policy_snapshot_publisher.py"
    publisher = records.get((publisher_path, "start"), [])
    if len(publisher) != 1:
        failures.append("native policy publisher start function is missing")
    else:
        forbidden = (
            "_publication_context",
            "_compiled_effective_policy",
            "load_guard_config",
        )
        if any(_call_in(publisher[0].node, name) for name in forbidden):
            failures.append("policy publisher start performs decision-time config or secret I/O")
    return failures


def _inventory(root: Path, reachable: tuple[FunctionRecord, ...]) -> list[IoObservation]:
    reachable_ids = {(record.path, record.qualname) for record in reachable}
    observations: list[IoObservation] = []
    source_root = root / "src/codex_plugin_scanner/guard"
    for path in sorted(source_root.rglob("*.py")):
        relative = _relative(path, root)
        tree = _parsed_module(path)
        module_records = tuple(_functions(tree, relative))
        for record in module_records:
            shadowed = _shadowed_names(root, relative, tree, record)
            for observation in _observations(record, shadowed):
                observations.append(
                    IoObservation(
                        observation.path,
                        observation.line,
                        observation.operation,
                        observation.kind,
                        observation.category,
                        (record.path, record.qualname) in reachable_ids or relative in _COMPATIBILITY_PATHS,
                    )
                )
    return sorted(
        set(observations),
        key=lambda item: (item.path, item.line, item.operation, item.kind),
    )


def validate(root: Path) -> dict[str, object]:
    """Validate current source in a fresh, bounded-lifetime analysis scope."""
    with analysis_cache():
        return _validate(root)


def _control_plane_remainder(inventory: list[IoObservation]) -> dict[str, object]:
    """Describe the unclassified remainder so the count cannot be read as a gate debt.

    Every unclassified operation is, by construction, off the hook decision path:
    `_validate` refuses to pass while one is reachable. Reporting only the raw
    category totals invites the opposite reading -- that thousands of operations
    are waiting to be classified -- so say plainly that the remainder is Python
    control plane and that none of it is reachable from a root.
    """
    remainder = [item for item in inventory if item.category.startswith("unclassified_python")]
    return {
        "operation_count": len(remainder),
        "file_count": len({item.path for item in remainder}),
        "reachable_count": sum(1 for item in remainder if item.reachable),
        "by_subpackage": dict(sorted(Counter(_subpackage(item.path) for item in remainder).items())),
    }


def _subpackage(path: str) -> str:
    tail = path.split("src/codex_plugin_scanner/guard/", 1)[-1]
    head, separator, _ = tail.partition("/")
    return head if separator else "<top-level>"


def _validate(root: Path) -> dict[str, object]:
    root = root.resolve()
    records = _function_map(root)
    reachable = _reachable_records(root, records)
    failures = _branch_failures(root, records)
    inventory = _inventory(root, reachable)
    reachable_bad = [item for item in inventory if item.reachable and item.category.startswith("unclassified_python")]
    if reachable_bad:
        failures.extend(
            f"reachable unclassified Python I/O: {item.path}:{item.line} {item.operation}" for item in reachable_bad
        )
    # A waiver the hook graph no longer reaches excuses nothing; one outside this tree is left alone.
    waived = {item.path for item in inventory if item.reachable and item.category == "pending_authority_migration"}
    stale = sorted(path for path in _PENDING_AUTHORITY_PATHS if path not in waived and (root / path).is_file())
    failures.extend(f"stale pending_authority_migration waiver: {path}" for path in stale)
    if failures:
        raise RuntimeError("; ".join(failures))
    reachable_inventory = [item for item in inventory if item.reachable]
    inventory_counts = Counter(item.category for item in inventory)
    return {
        "schema": SCHEMA,
        "status": "passed",
        "native_modes": sorted(NATIVE_MODES),
        "compatibility_modes": sorted(COMPATIBILITY_MODES),
        "capabilities": capability_contract(COMPATIBILITY_MODES),
        "roots": [f"{item.path}:{item.name}" for item in (_root_record(root, spec, records) for spec in ROOTS)],
        "reachable_function_count": len(reachable),
        "inventory_total": len(inventory),
        "inventory_by_category": dict(sorted(inventory_counts.items())),
        "control_plane_remainder": _control_plane_remainder(inventory),
        "inventory": [
            {
                "path": item.path,
                "line": item.line,
                "operation": item.operation,
                "kind": item.kind,
                "category": item.category,
                "reachable": item.reachable,
            }
            for item in reachable_inventory
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    payload = validate(args.root)
    rendered = json.dumps(payload, indent=2, sort_keys=True)
    print(rendered)
    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
