#!/usr/bin/env python3
"""Prove supported generic PreToolUse authority is native, with Python as transport only."""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
from typing import Final

SCHEMA: Final = "hol-guard-rust-pretool-no-python.v4"


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"could not inspect {path}") from exc


def required_tokens(path: Path, tokens: tuple[str, ...]) -> list[str]:
    source = read(path)
    return [f"{path.as_posix()} missing {token}" for token in tokens if token not in source]


def function_node(path: Path, name: str, *, class_name: str | None = None) -> ast.FunctionDef:
    tree = ast.parse(read(path), filename=path.as_posix())
    candidates: list[ast.FunctionDef] = []
    for node in tree.body:
        if class_name is None and isinstance(node, ast.FunctionDef) and node.name == name:
            candidates.append(node)
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            candidates.extend(child for child in node.body if isinstance(child, ast.FunctionDef) and child.name == name)
    if len(candidates) != 1:
        raise RuntimeError(f"expected exactly one {class_name or 'module'}.{name} in {path}")
    return candidates[0]


def function_calls(node: ast.AST, *, local_only: bool = False) -> set[str]:
    calls: set[str] = set()
    pending = [node]
    while pending:
        child = pending.pop()
        if (
            local_only
            and child is not node
            and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef))
        ):
            continue
        pending.extend(ast.iter_child_nodes(child))
        if not isinstance(child, ast.Call):
            continue
        if isinstance(child.func, ast.Name):
            calls.add(child.func.id)
        elif isinstance(child.func, ast.Attribute):
            calls.add(child.func.attr)
    return calls


def python_references(path: Path) -> set[str]:
    """Names a module defines, imports, references or calls; comments and strings are ignored."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names = function_calls(tree)
    for child in ast.walk(tree):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(child.name)
        elif isinstance(child, (ast.Import, ast.ImportFrom)):
            for alias in child.names:
                names.add(alias.name.rsplit(".", 1)[-1])
                if alias.asname:
                    names.add(alias.asname)
        elif isinstance(child, ast.Attribute):
            names.add(child.attr)
        elif isinstance(child, ast.Name):
            names.add(child.id)
    return names


_TYPED_FAIL_SAFE = frozenset(
    {
        "availability_harness_response",
        "_native_worker_fail_safe_result",
        "_runtime_hook_fail_safe_response",
    }
)


def _has_typed_fail_safe(node: ast.AST) -> bool:
    return bool(_TYPED_FAIL_SAFE.intersection(function_calls(node)))


def function_strings(node: ast.AST) -> set[str]:
    return {child.value for child in ast.walk(node) if isinstance(child, ast.Constant) and isinstance(child.value, str)}


def _function_node_or_none(path: Path, name: str, *, class_name: str | None = None) -> ast.FunctionDef | None:
    try:
        return function_node(path, name, class_name=class_name)
    except RuntimeError:
        return None


def _called_node(node: ast.AST, name: str) -> ast.Call | None:
    return next(
        (
            child
            for child in ast.walk(node)
            if isinstance(child, ast.Call)
            and (
                (isinstance(child.func, ast.Name) and child.func.id == name)
                or (isinstance(child.func, ast.Attribute) and child.func.attr == name)
            )
        ),
        None,
    )


def _exception_handler(node: ast.FunctionDef, exception_name: str) -> ast.ExceptHandler | None:
    return next(
        (
            child
            for child in ast.walk(node)
            if isinstance(child, ast.ExceptHandler)
            and isinstance(child.type, ast.Name)
            and child.type.id == exception_name
        ),
        None,
    )


def _server_graph_failures(root: Path) -> list[str]:
    # The native daemon owns the hook route; the resident library steps it
    # calls must not hydrate a payload or answer without a fail-safe.
    failures: list[str] = []
    calls = root / "src/codex_plugin_scanner/guard/routes/hook_calls.py"
    prepare = _function_node_or_none(calls, "hook_prepare")
    review = _function_node_or_none(calls, "hook_review")
    if prepare is None or review is None:
        failures.append("daemon hook library steps are incomplete")
        return failures
    if _called_node(prepare, "hydrate_hook_payload_reference") is not None:
        failures.append("daemon hook admission hydrates a payload before native dispatch")
    if _called_node(review, "hydrate_hook_payload_reference") is not None:
        failures.append("daemon hook review hydrates a payload before native dispatch")
    if (root / "src/codex_plugin_scanner/guard/daemon/server_runtime_hook.py").exists():
        failures.append("the retired Python hook route is back")
    generic = _exception_handler(review, "Exception")
    fallback = generic.body[-1] if generic and generic.body else None
    if not (
        isinstance(fallback, ast.Return)
        and isinstance(fallback.value, ast.Call)
        and isinstance(fallback.value.func, ast.Name)
        and fallback.value.func.id == "_review_fail_safe"
        and len(fallback.value.args) == 1
        and isinstance(fallback.value.args[0], ast.Name)
        and fallback.value.args[0].id == "args"
    ):
        failures.append("daemon hook review worker exception has no fail-safe response")
    return failures


def _native_cli_graph_failures(root: Path) -> list[str]:
    failures: list[str] = []
    native_cli = root / "src/codex_plugin_scanner/guard/cli/commands_hook_native_authority.py"
    native_route = _function_node_or_none(native_cli, "route_native_hook")
    if native_route is None:
        failures.append("CLI native route is missing")
        return failures
    if _called_node(native_route, "try_native_hook_authority") is None:
        failures.append("CLI native route does not call native authority")
    for retired in ("_try_source_ref_fast_path", "record_python_semantic_hook_route", "evaluate_source_file_ref"):
        if _called_node(native_route, retired) is not None:
            failures.append(f"CLI native route still calls retired Python route {retired}")
    if "_native_mode_requires_rust" in function_calls(native_route):
        failures.append("CLI native route still consults a retired native-mode predicate")
    unavailable_response = _function_node_or_none(native_cli, "_unavailable_cli_response")
    if not (
        _has_typed_fail_safe(native_route)
        or (
            "_unavailable_cli_response" in function_calls(native_route)
            and unavailable_response is not None
            and _has_typed_fail_safe(unavailable_response)
        )
    ):
        failures.append("CLI native route has no fail-safe native terminal")
    return failures


def _hook_cli_graph_failures(root: Path) -> list[str]:
    failures: list[str] = []
    hook_cli = root / "src/codex_plugin_scanner/guard/cli/commands_hook.py"
    hook_command = _function_node_or_none(hook_cli, "_run_guard_hook_command")
    if hook_command is None:
        failures.append("CLI hook command entrypoint is missing")
        return failures
    native_call = _called_node(hook_command, "route_native_hook")
    inputs = [
        child
        for child in ast.walk(hook_command)
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == "native_cli_hook_input"
    ]
    if not {"event_file", "raw_text"} <= {kw.arg for call in inputs for kw in call.keywords}:
        failures.append("CLI hook command does not send both input sources to Rust")
    if any(kw.arg in {"normalize", "harness"} for call in inputs for kw in call.keywords):
        failures.append("CLI hook command normalizes payload before native authority")
    if {"load_hook_payload", "read_hook_payload_text", "read_text", "loads", "open"} & function_calls(hook_command):
        failures.append("CLI hook command still loads a payload in Python")
    if native_call is None:
        failures.append("CLI hook command does not route through native authority")
    elif not {"payload", "admission", "started_at"} <= {
        kw.arg for kw in native_call.keywords if isinstance(kw.value, ast.Name) and kw.arg == kw.value.id
    }:
        failures.append("CLI hook command does not forward native admission and timing")
    for retired in ("hydrate_hook_payload_reference", "_normalize_hook_payload", "normalize_harness_payload"):
        if _called_node(hook_command, retired) is not None:
            failures.append(f"CLI hook command still calls retired Python helper {retired}")
    return failures


def _payload_graph_failures(root: Path) -> list[str]:
    failures: list[str] = []
    payload_support = root / "src/codex_plugin_scanner/guard/cli/commands_support_hook_payload_loader.py"
    if payload_support.exists():
        failures.append("Retired Python CLI hook payload loader is present")
    return failures


def _graph_failures(root: Path) -> list[str]:
    """Reject any path that can spill auto/force hooks into Python semantics."""
    failures: list[str] = []
    for check in (
        _server_graph_failures,
        _native_cli_graph_failures,
        _hook_cli_graph_failures,
        _payload_graph_failures,
    ):
        failures.extend(check(root))
    return failures


def _contract_failures(root: Path) -> list[str]:
    failures: list[str] = []
    checks = (
        (
            root / "rust/crates/guard-command/src/pretool/mod.rs",
            ("pub fn evaluate_pre_tool", "PreToolDecisionV1", "pub mod generic", "~/.npmrc"),
        ),
        (
            root / "rust/crates/guard-command/src/pretool/generic.rs",
            ("pub fn evaluate_pre_tool_envelope", "PreToolResultV1"),
        ),
        (
            root / "rust/crates/guard-command/src/pretool/generic_result.rs",
            ("native_pre_tool_unknown_review", "PreToolResultV1"),
        ),
        (
            root / "rust/crates/guard-runtime/src/runtime_cli.rs",
            ('command == "pre-tool"',),
        ),
        (
            root / "rust/crates/guard-runtime/src/resident_protocol.rs",
            (
                "pre-tool-command-authority-v1",
                "pre-tool-generic-authority-v1",
                # The edge checks its own answer; Python trusts it only then.
                "edge-self-check-v1",
                # The edge resolves the managed-policy view Python sends and
                # answers the structured mediation itself.
                "edge-structured-output-v1",
                # The resident PreToolUse frame carries the command model
                # request, now wrapped in the envelope that adds the path
                # context the lane runs in.
                "PreToolUse(crate::oneshot::PreToolRequestV1)",
            ),
        ),
        (
            root / "rust/crates/guard-runtime/src/edge.rs",
            ("evaluate_pre_tool_chain(", "edge_result_check::validate_pre_tool_result"),
        ),
        (
            # The native review and the policy join the edge runs before its
            # session stop; chained command steps are judged through it too.
            root / "rust/crates/guard-runtime/src/edge_pre_tool_chain.rs",
            ("evaluate_pre_tool_envelope", "apply_pre_tool_policy_for_hook"),
        ),
        (
            # PostToolUse is decided by the same native edge: the Rust review,
            # then the authenticated policy join, before any harness rendering.
            root / "rust/crates/guard-hook-core/src/lib.rs",
            ("pub fn review_post_tool",),
        ),
        (
            root / "rust/crates/guard-runtime/src/edge.rs",
            ("let native = review_post_tool(&request);", "apply_post_tool_policy"),
        ),
        (
            root / "rust/crates/guard-runtime/src/oneshot.rs",
            (
                "fn evaluate_pre_tool_bytes",
                "pre_tool_response",
                "evaluate_pre_tool_request",
                # The lane tells the runtime where the command runs, and says
                # so in its feature list so a caller knows the fields are read.
                "pre-tool-path-context-v1",
            ),
        ),
    )
    for path, tokens in checks:
        failures.extend(required_tokens(path, tokens))
    return failures


def _bridge_failures(root: Path) -> list[str]:
    failures: list[str] = []
    command_bridge = root / "src/codex_plugin_scanner/guard/native_pretool.py"
    failures.extend(
        required_tokens(
            command_bridge,
            (
                "def review_pre_tool_native(",
                "native_resident_client_request",
                '"operation": "pre_tool_use"',
            ),
        )
    )
    bridge_source = read(command_bridge)
    failures.extend(
        required_tokens(
            root / "src/codex_plugin_scanner/guard/native_hook_edge.py",
            (
                'offline_availability()["resident_transport"]["edge"]',
                'limit = deadline_monotonic + (_EDGE["rule_seconds"] if local_cli_rules is not None else 0)',
                'result = edge_projection({"raw": facts}, nested, limit, forward)',
                '"features": list(status.capabilities.features)',
                'if step["op"] != "transmit":',
                '"payload_bytes": len(raw),',
                'encoded = join_frame(step["frame"], raw)',
                'if result.get("accepted") is True and isinstance(response_payload, dict):',
            ),
        )
    )
    failures.extend(
        required_tokens(
            root / "rust/crates/guard-runtime/src/worker_envelope.rs",
            (
                'input["payload_bytes"].as_u64().ok_or(INVALID)?',
                "guard_contracts::MAX_NATIVE_REQUEST_BYTES",
                ".checked_sub(header.len() + suffix.len())",
                "if size > available as u64 {",
            ),
        )
    )
    failures.extend(
        required_tokens(
            root / "rust/crates/guard-runtime/src/worker_raw.rs",
            (
                "let Ok(admitted) = admission::admit(facts) else {",
                'let options = &admitted["options"];',
                ".extend(options.as_object().ok_or(INVALID)?.clone());",
                'frame["payload_bytes"] = host["payload_bytes"].clone();',
                "let Ok(envelope) = envelope::build(&frame) else {",
                "response::inspect(",
                '"admitted":admitted',
            ),
        )
    )
    failures.extend(
        required_tokens(
            root / "rust/crates/guard-runtime/src/worker_admission.rs",
            (
                "crate::resident_hook_edge_envelope::transport()",
                '!offered(&plan["required"])',
                'profile.get("requires").is_some_and(|needs| !offered(needs))',
                "crate::hook_direct::pi::structured_mediation(harness, &event)",
                '"structured" => structured',
                '"unstructured" => !structured',
                'plan["channels"][name]',
                'for name in ["rules", "review", "view", "binding"]',
                "channel(name) && !offered(&plan[name])",
            ),
        )
    )
    contract = root / "src/codex_plugin_scanner/guard/contracts/hook-offline-availability.v1.json"
    edge = json.loads(read(contract))["resident_transport"]["edge"]
    if (
        "edge-self-check-v1" not in edge["required"]
        or not {"pre-tool-generic-authority-v1", "git-execution-context-v1"}
        <= set(edge["events"]["PreToolUse"]["requires"])
        or edge["view"] != "edge-structured-output-v1"
        or edge["binding"] != "edge-structured-output-binding-v1"
        or edge["channels"]["binding"] != ["structured"]
        or edge["channels"]["view"] != ["unstructured", "configured"]
        or edge["channels"]["rules"] != ["tool", "local"]
        or edge["channels"]["review"] != ["tool", "local", "digest"]
        or edge["channels"]["handoff"] != ["tool", "containment", "envelope", "handoff"]
        or edge["channels"]["queue"] != [*edge["channels"]["handoff"], "queue"]
    ):
        failures.append("resident edge contract lacks required native authority checks")
    # The edge checks its own pre-tool result and receipt before it answers.
    failures.extend(
        required_tokens(
            root / "rust/crates/guard-runtime/src/edge_result_check.rs",
            ("guard-pre-tool-result.v1", "fn pre_tool_result(", "fn receipt_agrees("),
        )
    )
    command_review = function_node(command_bridge, "review_pre_tool_native")
    if "native_resident_client_request" not in function_calls(command_review):
        failures.append("review_pre_tool_native does not invoke native_resident_client_request")
    if "pre_tool_use" not in function_strings(command_review):
        failures.append("review_pre_tool_native does not construct the native pre_tool_use operation")
    if "Python remains authoritative" in read(root / "src/codex_plugin_scanner/guard/native_command_model.py"):
        failures.append("native_command_model.py still describes Python as authoritative")
    if "Python remains authoritative" in bridge_source:
        failures.append(f"{command_bridge.as_posix()} still describes Python as authoritative")
    review_start = bridge_source.find("def review_pre_tool_native(")
    review_end = bridge_source.find("\n__all__", review_start)
    review_body = bridge_source[review_start:review_end] if review_start >= 0 and review_end > review_start else ""
    if "evaluate_command(" in review_body:
        failures.append("review_pre_tool_native invokes the Python command evaluator")
    for retired_transport in ("run_isolated_hook_process", "resident_native_request"):
        if retired_transport in review_body:
            failures.append(f"review_pre_tool_native still invokes {retired_transport}")
    return failures


def _worker_failures(root: Path) -> list[str]:
    failures: list[str] = []
    hook_worker = root / "src/codex_plugin_scanner/guard/hook_review/hook_worker.py"
    native_hook = root / "src/codex_plugin_scanner/guard/hook_review/hook_worker_native.py"
    failures.extend(
        required_tokens(
            hook_worker,
            ("from ..native_hook_edge import review_raw_hook_native",),
        )
    )
    failures.extend(required_tokens(native_hook, ("unavailable_event_code(event_name)", "_record_unavailable_native(")))
    native_review = root / "src/codex_plugin_scanner/guard/hook_review/hook_worker_native_review.py"
    review_chain = (
        (native_hook, "_review_native_edge", "HookWorkerNativeMixin", "review_native_edge"),
        (native_review, "review_native_edge", None, "_review_native_edge_once"),
        (native_review, "_review_native_edge_once", None, "_review_native_edge_with_snapshot"),
    )
    # Follow the extracted bounded-review helper instead of requiring the old
    # direct call. Every link must still reach the snapshot-bound native edge.
    for path, name, class_name, callee in review_chain:
        node = function_node(path, name, class_name=class_name)
        # A nested retry callback cannot establish that the initial review ran.
        if callee not in function_calls(node, local_only=name == "review_native_edge"):
            failures.append(f"{class_name or 'module'}.{name} does not invoke {callee}")
    native_edge_snapshot = function_node(
        native_hook, "_review_native_edge_with_snapshot", class_name="HookWorkerNativeMixin"
    )
    if "dispatch_native_review" not in function_calls(native_edge_snapshot):
        failures.append("HookWorkerNativeMixin._review_native_edge_with_snapshot does not invoke the native hook edge")
    if "exchange" not in function_calls(native_edge_snapshot):
        failures.append("HookWorkerNativeMixin._review_native_edge_with_snapshot does not invoke exchange")
    direct_path = root / "src/codex_plugin_scanner/guard/native_hook_direct.py"
    if not direct_path.is_file():
        failures.append("missing native review transport")
    else:
        calls = function_calls(function_node(direct_path, "dispatch_native_review"))
        for required in ("native_hook_direct", "_review_raw_hook_native"):
            if required not in calls:
                failures.append(f"dispatch_native_review does not invoke {required}")
    # The resident renders the harness response for the edge decision; the
    # worker returns that rendering instead of building PostToolUse output.
    edge_calls = function_calls(native_edge_snapshot)
    if "_edge_harness_response" not in edge_calls:
        failures.append(
            "HookWorkerNativeMixin._review_native_edge_with_snapshot does not return the native edge harness response"
        )
    if "harness_json_from_native_post_tool" in edge_calls:
        failures.append("HookWorkerNativeMixin._review_native_edge_with_snapshot renders PostToolUse in Python")
    if "review_post_tool" in python_references(native_hook) | python_references(hook_worker):
        failures.append("worker decides PostToolUse in Python instead of the native edge")
    raw_edge_review = function_node(hook_worker, "_review_raw_hook_native", class_name="HookWorker")
    if "review_raw_hook_native" not in function_calls(raw_edge_review):
        failures.append("HookWorker._review_raw_hook_native does not invoke review_raw_hook_native")
    return failures


def run(root: Path) -> dict[str, object]:
    failures = _contract_failures(root)
    failures.extend(_bridge_failures(root))
    failures.extend(_worker_failures(root))
    failures.extend(_graph_failures(root))
    result: dict[str, object] = {
        "schema": SCHEMA,
        "status": "passed" if not failures else "failed",
        "failures": failures,
    }
    if failures:
        raise RuntimeError(json.dumps(result, indent=2, sort_keys=True))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    result = run(args.root.resolve())
    rendered = json.dumps(result, indent=2, sort_keys=True)
    print(rendered)
    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
