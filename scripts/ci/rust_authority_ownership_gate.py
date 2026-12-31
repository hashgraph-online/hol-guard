#!/usr/bin/env python3
"""Enforce HOL Guard's permanent Rust runtime authority boundary."""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Final

if __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.hook_data_plane_ownership_contract import (
    SCHEMA,
    load_manifest,
    registered_harnesses,
    validate_installed_proof_environment,
)
from scripts.ci.python_hook_semantic_callgraph_gate import _graph_failures as _python_semantic_graph_failures
from scripts.ci.rust_pretool_no_python_gate import _graph_failures

MANIFEST = Path("docs/guard/contracts/hook-data-plane-ownership.v2.json")
SELF_PROTECTED_PATHS: Final = frozenset(
    {
        ".github/workflows/nightly-native.yml",
        "docs/guard/contracts/hook-data-plane-ownership.v2.json",
        "scripts/ci/hook_data_plane_ownership_contract.py",
        "scripts/ci/native_approval_contract_gate.py",
        "scripts/ci/python_hook_semantic_callgraph_gate.py",
        "scripts/ci/rust_authority_ownership_gate.py",
        ".github/workflows/publish.yml",
    }
)
TEMPORARY_PATHS: Final = (
    Path(".github/workflows/rust-local-toolchain-export.yml"),
    Path(".github/workflows/rust-pretool-authority-bootstrap.yml"),
    Path(".github/workflows/rust-pretool-authority-orchestrator.yml"),
    Path(".github/workflows/rust-authority-batch1-finalize.yml"),
    Path(".github/workflows/rust-authority-batch1-merge-gate.yml"),
    Path(".github/workflows/rust-posttool-authority-bootstrap.yml"),
    Path(".github/workflows/rust-posttool-authority-orchestrator.yml"),
    Path(".github/workflows/rust-posttool-authority-lint-fix.yml"),
    Path(".github/workflows/rust-authority-batch2-merge-gate.yml"),
    Path(".github/workflows/rust-authority-batch2-retry-merge-v2.yml"),
    Path(".github/workflows/rust-authority-batch2-converge-v3.yml"),
    Path(".github/workflows/rust-authority-batch2-converge-v4.yml"),
    Path(".github/workflows/rust-authority-final-orchestrator.yml"),
    Path(".github/workflows/rust-authority-final-lint-fix.yml"),
    Path(".github/workflows/rust-authority-final-merge-gate.yml"),
    Path(".github/workflows/rust-authority-final-retry-merge-v2.yml"),
    Path(".github/workflows/rust-authority-batch3-converge-v3.yml"),
    Path("scripts/ci/bootstrap_rust_pretool_authority.sh"),
    Path("scripts/ci/bootstrap_rust_posttool_authority.sh"),
    Path("scripts/ci/fallback_rust_posttool_authority.py"),
    Path("scripts/ci/converge_rust_posttool_authority_v2.py"),
    Path("scripts/ci/harden_rust_policy_snapshot_v3.py"),
    Path("scripts/ci/select_rust_posttool_authority_candidate_v2.sh"),
    Path("scripts/ci/rust_authority_ownership_gate_v2.py"),
    Path("scripts/ci/rust_authority_ownership_gate_v3.py"),
    Path("scripts/ci/finalize_rust_authority_migration.py"),
    Path("scripts/ci/finalize_rust_authority_migration_v2.py"),
    Path("docs/guard/.batch1-merge-probe"),
    Path("docs/guard/rust-authority-batch-2-bootstrap.md"),
    Path("rust/AUTHORITY_BATCH_1"),
    Path("rust/AUTHORITY_BATCH_1_FINAL"),
    Path("rust/AUTHORITY_BATCH_2"),
    Path("rust/AUTHORITY_BATCH_2_FINAL"),
    Path("rust/AUTHORITY_FINAL"),
)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise RuntimeError(f"required authority source is missing: {path}") from exc


def _python_imports_function(path: Path, module_suffix: str, name: str) -> bool:
    tree = ast.parse(_read(path), filename=str(path))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.ImportFrom)
            and (node.module or "").endswith(module_suffix)
            and any(alias.name == name for alias in node.names)
        ):
            return True
    return False


def _registered_harnesses() -> frozenset[str]:
    return registered_harnesses()


def _manifest() -> dict[str, object]:
    value = load_manifest(MANIFEST)
    protected_patterns, owner_patterns = _manifest_patterns(value)
    for path in _repository_matches(protected_patterns):
        if not any(_matches(path, pattern) for pattern in owner_patterns):
            raise RuntimeError(f"protected hook data-plane path has no ownership mapping: {path}")
    return value


def _matches(path: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(path, pattern)


def _node_patterns(manifest: dict[str, object]) -> tuple[str, ...]:
    nodes = manifest.get("nodes")
    if not isinstance(nodes, list):
        return ()
    return tuple(
        pattern
        for node in nodes
        if isinstance(node, dict) and isinstance(node.get("paths"), list)
        for pattern in node["paths"]
        if isinstance(pattern, str)
    )


def _manifest_patterns(manifest: dict[str, object]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    protected = manifest.get("protected_change_globs")
    protected_patterns = (
        tuple(pattern for pattern in protected if isinstance(pattern, str)) if isinstance(protected, list) else ()
    )
    owner_patterns = _node_patterns(manifest)
    return tuple(dict.fromkeys((*protected_patterns, *owner_patterns, *SELF_PROTECTED_PATHS))), owner_patterns


def _repository_matches(patterns: tuple[str, ...]) -> tuple[str, ...]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        check=True,
        capture_output=True,
        text=True,
    )
    tracked_paths = result.stdout.split("\0")
    return tuple(
        sorted(path for path in tracked_paths if path and any(_matches(path, pattern) for pattern in patterns))
    )


def _manifest_at_ref(base_ref: str | None) -> dict[str, object] | None:
    if not base_ref or set(base_ref) == {"0"}:
        return None
    result = subprocess.run(
        ["git", "show", f"{base_ref}:{MANIFEST.as_posix()}"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return None
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
        return None
    return payload


def _changed_files(base_ref: str | None) -> tuple[str, ...]:
    if not base_ref or set(base_ref) == {"0"}:
        return ()
    result = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "--diff-filter=ACMRD", f"{base_ref}...HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return tuple(line.strip() for line in result.stdout.splitlines() if line.strip())


def _changed_path_gate(manifest: dict[str, object], base_ref: str | None) -> tuple[str, ...]:
    changed = _changed_files(base_ref)
    head_protected, head_owners = _manifest_patterns(manifest)
    base_manifest = _manifest_at_ref(base_ref)
    if base_manifest is None:
        base_protected: tuple[str, ...] = ()
        base_owners: tuple[str, ...] = ()
    else:
        base_protected, base_owners = _manifest_patterns(base_manifest)
        _coverage_narrowing_gate(
            base_protected=base_protected,
            base_owners=base_owners,
            head_protected=head_protected,
            head_owners=head_owners,
        )
    protected = tuple(dict.fromkeys((*base_protected, *head_protected, *SELF_PROTECTED_PATHS)))
    for path in changed:
        if not any(_matches(path, pattern) for pattern in protected):
            continue
        owners = head_owners if Path(path).exists() else tuple(dict.fromkeys((*base_owners, *head_owners)))
        if not any(_matches(path, pattern) for pattern in owners):
            raise RuntimeError(f"changed hook data-plane path has no ownership mapping: {path}")
    return changed


def _coverage_narrowing_gate(
    *,
    base_protected: tuple[str, ...],
    base_owners: tuple[str, ...],
    head_protected: tuple[str, ...],
    head_owners: tuple[str, ...],
) -> None:
    for path in _repository_matches(base_protected):
        if not any(_matches(path, pattern) for pattern in head_protected):
            raise RuntimeError(f"live hook data-plane protection was removed: {path}")
    for path in _repository_matches(base_owners):
        if not any(_matches(path, pattern) for pattern in head_owners):
            raise RuntimeError(f"live hook data-plane ownership was removed: {path}")


def _pretool_gate() -> None:
    graph_failures = _graph_failures(Path("."))
    if graph_failures:
        raise RuntimeError("; ".join(graph_failures))
    semantic_graph_failures = _python_semantic_graph_failures(Path("."))
    if semantic_graph_failures:
        raise RuntimeError("; ".join(semantic_graph_failures))

    pretool = Path("src/codex_plugin_scanner/guard/native_pretool.py")
    if _python_imports_function(pretool, "command_evaluation", "evaluate_command"):
        raise RuntimeError("native PreToolUse transport imports the Python command evaluator")
    if "evaluate_command(" in _read(pretool):
        raise RuntimeError("native PreToolUse transport calls the Python command evaluator")
    # The resident holds a PreToolUse verdict at its own floor; Python never
    # asks for one or picks one.
    if (
        "native_pre_tool_policy_floor" in _read(pretool)
        or Path("src/codex_plugin_scanner/guard/native_hook_pretool_floor.py").exists()
    ):
        raise RuntimeError("native PreToolUse transport still carries a Python policy floor")
    _assert_containment_routed_by_resident()
    hook = _read(Path("src/codex_plugin_scanner/guard/hook_review/hook_worker.py"))
    native_hook = _read(Path("src/codex_plugin_scanner/guard/hook_review/hook_worker_native.py"))
    if "return self._review_native_edge(" not in hook:
        raise RuntimeError("PreToolUse hook path is not bound to the native runtime")
    if "_review_pre_tool_http" in native_hook or "_mode_surface_response" in native_hook:
        raise RuntimeError("retired non-native PreToolUse mode surfaces remain in the hook worker")
    edge_region = re.search(r"def _review_native_edge_with_snapshot\([\s\S]*?(?=\n    def _)", native_hook)
    contract = json.loads(_read(Path("src/codex_plugin_scanner/guard/contracts/hook-offline-availability.v1.json")))
    if (
        edge_region is None
        or "unavailable_event_code(event_name)" not in edge_region.group(0)
        or "reason_code=reason_code" not in edge_region.group(0)
        or contract["codes"]["PreToolUse"] != "native_pre_tool_unavailable"
    ):
        raise RuntimeError("PreToolUse does not fail closed when native is unavailable")
    if "evaluate_source_file_ref(" in native_hook or "self.engine.review(" in native_hook:
        raise RuntimeError("native PreToolUse worker still calls a Python semantic evaluator")

    command_model = Path("src/codex_plugin_scanner/guard/native_command_model.py")
    if command_model.exists():
        model = _read(command_model)
        if "native_resident_client_request" in model or "native_runtime_status" in model:
            raise RuntimeError("command-model projection reaches the native runtime itself")
        if "Python remains authoritative" in model:
            raise RuntimeError("command-model bridge still declares Python authority")

    runtime = "\n".join(
        _read(path)
        for path in (
            Path("rust/crates/guard-runtime/src/lib.rs"),
            Path("rust/crates/guard-runtime/src/resident_protocol.rs"),
        )
    )
    command = _read(Path("rust/crates/guard-command/src/lib.rs"))
    combined = runtime + "\n" + command
    if not re.search(r"PreToolUse|pre_tool|pre-tool", combined):
        raise RuntimeError("Rust runtime does not implement PreToolUse authority")


def _posttool_gate() -> None:
    hook = _read(Path("src/codex_plugin_scanner/guard/hook_review/hook_worker.py"))
    if re.search(
        r"if response is None:\s*response = self\.engine\.review\(request\)",
        hook,
    ):
        raise RuntimeError("supported PostToolUse still spills into Python semantic evaluation")
    if "_review_post_tool_http" in hook or "native_mode()" in hook:
        raise RuntimeError("PostToolUse still carries a retired non-native mode branch")

    native = _read(Path("src/codex_plugin_scanner/guard/native_runtime.py"))
    if "currently supported Python reference backend remains authoritative" in native:
        raise RuntimeError("native runtime still declares Python PostToolUse authority")

    core = _read(Path("rust/crates/guard-hook-core/src/lib.rs"))
    for required in ("review_post_tool", "read_bounded", "scan_text"):
        if required not in core:
            raise RuntimeError(f"Rust PostToolUse core is missing {required}")


def _mode_gate() -> None:
    relevant = [
        Path("src/codex_plugin_scanner/guard/native_runtime.py"),
        Path("src/codex_plugin_scanner/guard/native_command_model.py"),
        Path("docs/guard/all-harness-hook-review.md"),
        Path("docs/guard/harness-support.md"),
    ]
    strict_mode = re.compile(r"(?i)(native|rust|runtime)[-_ ]strict|strict[-_ ]mode|mode[=: ]+strict")
    found: list[str] = []
    for path in relevant:
        if path.exists() and strict_mode.search(_read(path)):
            found.append(str(path))
    if found:
        raise RuntimeError(f"retired strict-mode terminology remains: {found}")


def _policy_and_identity_gate() -> None:
    cargo = _read(Path("rust/crates/guard-runtime/Cargo.toml"))
    runtime = "\n".join(
        _read(path)
        for path in (
            Path("rust/crates/guard-runtime/src/lib.rs"),
            Path("rust/crates/guard-runtime/src/resident_protocol.rs"),
        )
    )
    native = _read(Path("src/codex_plugin_scanner/guard/native_runtime.py"))
    release = _read(Path("scripts/verify_native_runtime_release.py"))
    if "guard-policy-snapshot" not in cargo:
        raise RuntimeError("hol-guard-runtime does not link guard-policy-snapshot")
    if "PolicySnapshot" not in runtime and "policy_snapshot" not in runtime:
        raise RuntimeError("hol-guard-runtime does not consume policy snapshots")
    if "rule_digest" not in runtime:
        raise RuntimeError("native policy snapshot is not rule-digest bound")
    for required in (
        "native_manifest_runtime_mismatch",
        "native_manifest_version_mismatch",
        "native_manifest_rule_mismatch",
        "runtime_sha256",
    ):
        if required not in native and required not in release:
            raise RuntimeError(f"bundled runtime identity guard is missing: {required}")


def _workflow_gate() -> None:
    path = Path(".github/workflows/nightly-native.yml")
    source = _read(path)
    if "fetch-depth: 0" not in source or "--base-ref" not in source:
        raise RuntimeError("nightly authority job is missing its full-history diff gate")
    required_commands = (
        "rust_authority_ownership_gate.py",
        "rust_pretool_authority_integration.py",
        "rust_posttool_failclosed_integration.py",
        "test_guard_native_runtime_differential.py",
        "test_guard_native_runtime_mutation_differential.py",
        "test_native_hol_guard_wheel.py",
        "python_hook_semantic_callgraph_gate.py",
    )
    missing_commands = [value for value in required_commands if value not in source]
    if missing_commands:
        raise RuntimeError(f"authority workflow integration coverage is incomplete: {missing_commands}")
    if "bench_guard_native_release_gate.py" not in _read(Path(".github/workflows/rust-runtime-performance.yml")):
        raise RuntimeError("native release performance gate is not run by the performance workflow")
    validate_installed_proof_environment(source)


def _docs_gate() -> None:
    architecture = _read(Path("docs/guard/all-harness-hook-review.md"))
    support = _read(Path("docs/guard/harness-support.md"))
    forbidden = (
        "PreToolUse, UserPromptSubmit, and PermissionRequest events raise",
        "causing the server to fall through to the legacy CLI path",
        "Python remains authoritative",
    )
    for value in forbidden:
        if value in architecture or value in support:
            raise RuntimeError(f"legacy Python authority documentation remains: {value}")
    if "Rust Authority Boundary" not in architecture or "Rust Authority Boundary" not in support:
        raise RuntimeError("Rust authority boundary is not documented on both harness pages")


def _hygiene_gate() -> None:
    residue = [str(path) for path in TEMPORARY_PATHS if path.exists()]
    if residue:
        raise RuntimeError(f"temporary Rust migration delivery residue remains: {residue}")


def _ordered_call_names(node: ast.AST) -> list[str]:
    names: list[str] = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
            names.append(child.func.id)
        names.extend(_ordered_call_names(child))
    return names


_CONTAINMENT_ADAPTER = Path("src/codex_plugin_scanner/guard/native_caller.py")
_CONTAINMENT_DAEMON = Path("src/codex_plugin_scanner/guard/hook_review/hook_worker_native.py")
# The routing tables the resident's ``containment_route``/``containment_sink`` replaced.
_RETIRED_CONTAINMENT_TABLES = frozenset(
    {"_PROFILES", "_ROUTED_HARNESSES", "_SINK_HARNESSES", "_WINDOWS_PROFILES", "_WINDOWS_SINK_HARNESSES"}
)


def _top_level_function(tree: ast.Module, name: str, path: Path) -> ast.FunctionDef:
    fn = next((node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name), None)
    if fn is None:
        raise RuntimeError(f"{path}: {name} is missing")
    return fn


def _assert_containment_routed_by_resident() -> None:
    """Containment routing is the resident's answer on the hook path; Python only does the I/O."""

    if _CONTAINMENT_ADAPTER.with_name("contained_sink_command.py").exists():
        raise RuntimeError("the retired contained command builder returned")
    launcher = _read(Path("rust/crates/guard-runtime/src/hook_launch_cli.rs"))
    if "Request::ContainedCliCommand(" not in launcher:
        raise RuntimeError("the native launcher no longer builds the contained command")
    adapter = ast.parse(_read(_CONTAINMENT_ADAPTER), filename=str(_CONTAINMENT_ADAPTER))
    for node in adapter.body:
        targets = (
            node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        )
        names = {target.id for target in targets if isinstance(target, ast.Name)}
        if names & _RETIRED_CONTAINMENT_TABLES:
            raise RuntimeError(f"containment adapter keeps a Python routing table: {sorted(names)}")
        if isinstance(node, ast.FunctionDef) and node.name == "platform_contains":
            raise RuntimeError("containment adapter still decides which host runs a profile")
    # The edge writes the request snapshot and quotes the sink command; the
    # adapter only names the argv that starts Guard's CLI.
    defined_adapter = {node.name for node in adapter.body if isinstance(node, ast.FunctionDef)}
    if "route_zcode_containment" in defined_adapter:
        raise RuntimeError("containment adapter still asks the resident to rewrite the receipt")
    imported: set[str] = set()
    for node in ast.walk(adapter):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split(".")[0])
    if imported & {"os", "tempfile", "shlex", "json", "hashlib"}:
        raise RuntimeError(f"containment adapter writes or quotes the sink request itself: {sorted(imported)}")
    # The Rust client consumes the resident stamps even for an older peer.
    daemon = _read(_CONTAINMENT_DAEMON)
    transport = _read(Path("src/codex_plugin_scanner/guard/native_hook_direct.py"))
    dispatch = _read(Path("rust/crates/guard-runtime/src/worker_dispatch.rs"))
    driver = _read(Path("rust/crates/guard-runtime/src/worker_delivery.rs"))
    handoff = _read(Path("rust/crates/guard-runtime/src/resident_hook_handoff.rs")).split("#[cfg(test)]")[0]
    client = _read(Path("rust/crates/guard-runtime/src/managed_resident_client_request.rs"))
    if (
        'edge["containment_route"] == "sink"' not in handoff
        or "plan.project(reply)" not in client
        or '"command": ["worker-delivery", "--stdio"]' not in transport
        or "session.dispatch(&facts)" not in driver
        or "hook_direct_evidence::worker()" not in dispatch
        or "hook_policy_fence_window_op::refresh_plan()" not in dispatch
        or "self.settle(&reply)" not in dispatch
        or "exchange(path, limit, _DRIVER, facts, respond" not in daemon
        or 'match edge.get("worker_handoff")' not in driver
        or "resident_hook_handoff::route(edge," not in driver
        or "native_containment_route" in daemon
        or 'edge.get("containment_route"' in daemon
    ):
        raise RuntimeError("daemon containment does not route by the resident's stamped route")
    edge = _read(Path("rust/crates/guard-runtime/src/edge.rs"))
    if "edge_route(" not in edge:
        raise RuntimeError("the resident's PreToolUse edge does not carry its containment route")
    # The edge folds the sink rewrite into its answer only after its own
    # self-check, and through the resident's rewrite; a sink route the edge
    # did not mark is the outage, never a second resident call.
    checked = edge.find("edge_result_check::check(&edge)")
    attached = edge.find("edge_containment::attach(")
    if checked < 0 or attached < checked:
        raise RuntimeError("the edge's containment rewrite is not answered after its self-check")
    if "containment_rewrite_with(&inputs" not in _read(Path("rust/crates/guard-runtime/src/edge_containment.rs")):
        raise RuntimeError("the edge's containment rewrite is not the resident's rewrite")
    if (
        'edge["containment_rewrite"].as_str()' not in handoff
        or 'Some("routed" | "kept")' not in handoff
        or '(true, true) => "exact_then_outage"' not in handoff
        or '(false, true) => "outage"' not in handoff
        or '"exact_then_outage": ["exact", "outage"]' not in handoff
        or '"outage": ["outage"]' not in handoff
        or '"outage": {"failure": "outage"}' not in handoff
        or 'let handoff = &plan["handoffs"][route]' not in driver
        or "compile_delivery(&mut plan)" not in handoff
        or 'outcomes[name] = json!({"outage": plan["outages"][failure]})' not in handoff
        or 'let key = finish[failed][returned].as_str().unwrap_or("invalid")' not in handoff
        or 'handoff["delivery"] = json!([row(0), row(1)])' not in handoff
        or 'handoff["delivery"][usize::from(!failure.is_null())]' not in driver
        or "[usize::from(!callback.is_null())]" not in driver
        or 'if let Some(outage) = terminal.get("outage")' not in driver
        or "let mut result = outage.clone();" not in driver
        or 'result["reason_code"] = json!(code);' not in driver
        or 'reason_code=outcome.get("reason_code",' not in daemon
        or 'reason=outcome.get("reason")' not in daemon
        or 'edge.get("containment_rewrite")' in daemon
    ):
        raise RuntimeError("daemon sink routing does not answer an unmarked edge with the outage")
    if "route_zcode_containment" in daemon or "native_containment_rewrite(" in daemon:
        raise RuntimeError("daemon sink routing asks the resident for a second rewrite")


def _cli_gate() -> None:
    hook = _read(Path("src/codex_plugin_scanner/guard/cli/commands_hook.py"))
    if "route_native_hook" not in hook:
        raise RuntimeError("CLI hook path does not consult native authority")
    path = Path("src/codex_plugin_scanner/guard/cli/commands_hook_native_authority.py")
    tree = ast.parse(_read(path), filename=str(path))
    fn = next(
        (node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "route_native_hook"),
        None,
    )
    if fn is None:
        raise RuntimeError("CLI native authority helper is missing")
    calls = _ordered_call_names(fn)
    if "try_native_hook_authority" not in calls:
        raise RuntimeError("CLI hook path is missing native authority routing")
    for retired in ("_try_source_ref_fast_path", "record_python_semantic_hook_route", "evaluate_source_file_ref"):
        if retired in calls:
            raise RuntimeError(f"CLI hook path still calls retired Python route {retired}")
    native_cli = _read(path)
    if "HookReviewEngine" in native_cli or "evaluate_command(" in native_cli:
        raise RuntimeError("CLI native authority path still imports a Python semantic replica")


def run(root: Path, *, base_ref: str | None = None) -> dict[str, object]:
    original = Path.cwd()
    try:
        if root != original:
            import os

            os.chdir(root)
        manifest = _manifest()
        changed = _changed_path_gate(manifest, base_ref)
        _pretool_gate()
        _posttool_gate()
        _mode_gate()
        _policy_and_identity_gate()
        _workflow_gate()
        _docs_gate()
        _hygiene_gate()
        _cli_gate()
        return {
            "schema": SCHEMA,
            "status": "passed",
            "manifest": manifest,
            "changed_files_checked": list(changed),
        }
    finally:
        if Path.cwd() != original:
            import os

            os.chdir(original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--json", type=Path)
    parser.add_argument("--base-ref")
    parsed = parser.parse_args()
    payload = run(parsed.root.resolve(), base_ref=parsed.base_ref)
    rendered = json.dumps(payload, indent=2, sort_keys=True)
    print(rendered)
    if parsed.json is not None:
        parsed.json.parent.mkdir(parents=True, exist_ok=True)
        parsed.json.write_text(rendered + "\n", encoding="utf-8")
    raise SystemExit(0)
