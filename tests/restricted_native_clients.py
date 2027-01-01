"""Test clients for resident contained-run readings no runtime module asks for.

The sink reads every kind at once through `contained_kind`; these single-kind
clients keep the tests driving the resident's per-kind answers directly.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_restricted_pytest
from codex_plugin_scanner.guard.native_restricted_pytest import restricted_native
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import RestrictedPytestError

# What an installed Guard answers Claude Code for an action it lets through under
# its default setting: the allow is stated only inside the hook output.
CLAUDE_ALLOW: dict[str, object] = {
    "continue": True,
    "policy_action": "warn",
    "reason_code": "native_policy_warning",
    "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"},
}
KIND_NAMES = frozenset({"inline_eval", "node_test", "vitest", "git", "node_tool", "package_test"})


def workspace_receipt(**changes: object) -> dict[str, object]:
    value: dict[str, object] = {
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
        "command_binding_digest": "a" * 64,
    }
    return value | changes


def check_receipt(
    kind: str,
    plan_profile: str | None,
    command: list[str],
    response: object,
    *,
    role: str = "planned",
    mode: str = "live",
    issued: bool = False,
) -> str:
    """Ask the planner to bind a fresh receipt without forwarding approval details."""
    from codex_plugin_scanner.guard.native_restricted_pytest import restricted_native as ask
    from codex_plugin_scanner.guard.runtime.contained_test_request import _project, _reject, _verification_failure

    if not isinstance(response, Mapping):
        raise _reject()
    receipt = _project(response, "check", role)

    try:
        answer = ask(
            "contained_expectation",
            {
                "kind": kind,
                "plan_profile": plan_profile,
                "command": command,
                "check": {"role": role, "receipt": receipt},
                "step": {"mode": mode, "issued": issued},
            },
            dict,
        )
    except RestrictedPytestError as error:
        raise _verification_failure(response) from error
    if not isinstance(answer, dict) or set(answer) != {"action"}:
        raise _verification_failure(response)
    action = answer["action"]
    if not isinstance(action, str) or action not in ("finish", "original", "anchor", "reject"):
        raise _verification_failure(response)
    return action


def receipt_route(response: object) -> str:
    """Read the native route without sending command text or approval details."""
    from codex_plugin_scanner.guard.native_restricted_pytest import restricted_native as ask
    from codex_plugin_scanner.guard.runtime.contained_authority import AUTHORITY, authority_unavailable
    from codex_plugin_scanner.guard.runtime.contained_test_request import _verification_failure, route_fields

    if not isinstance(response, Mapping) or authority_unavailable(response):
        return "other"
    fields = route_fields(response)
    try:
        answer = ask("contained_expectation", {"route": fields}, dict)
    except RestrictedPytestError as error:
        raise _verification_failure(response) from error
    if isinstance(answer, dict) and set(answer) == {"route"}:
        route = answer["route"]
        if isinstance(route, str) and route in AUTHORITY["route"]:
            return route
    raise _verification_failure(response)


def receipt_matches(receipt: object) -> bool:
    """Whether `receipt` is a live workspace-sandbox requirement."""
    return receipt_route(receipt) == "workspace"


def is_inline_eval(command: Sequence[str]) -> bool:
    return restricted_native("inline_eval", {"command": list(command)}, bool)


def python_runtime_args(command: Sequence[str]) -> tuple[str, ...] | None:
    value = restricted_native("python_runtime_args", {"command": list(command)}, (list, type(None)))
    return tuple(value) if value is not None else None


def is_package_test(command: Sequence[str]) -> bool:
    """True when the command is a package manager running its own test script.

    The answer rides on the reading the sink already asks for, so a contained
    run learns every route its words can take from one call to native
    authority rather than one call per route.
    """

    kinds = restricted_native("contained_kind", {"command": [str(item) for item in command]}, dict)
    answer = kinds.get("package_test")
    if set(kinds) != KIND_NAMES or type(answer) is not bool:
        raise RestrictedPytestError("package_test_invalid_command", "Guard could not read this command.")
    return answer


_EXPECTATIONS = {
    ("inline_eval", "python-eval-readonly-v1"): "native_python_eval_readonly_containment_required",
    ("node_tool", "node-build-output-v1"): "native_node_build_output_containment_required",
    ("node_tool", "node-tool-readonly-v1"): "native_node_tool_readonly_containment_required",
    ("git", None): "native_git_readonly_containment_required",
    ("vitest", None): "native_vitest_readonly_containment_required",
    ("node_test", None): "native_node_test_readonly_containment_required",
    ("pytest", None): "native_pytest_readonly_containment_required",
}
_PROFILES = {
    "native_bun_eval_readonly_containment_required": "node-eval-readonly-v1",
    "native_node_eval_readonly_containment_required": "node-eval-readonly-v1",
    "native_python_eval_readonly_containment_required": "python-eval-readonly-v1",
    "native_node_build_output_containment_required": "node-build-output-v1",
    "native_node_tool_readonly_containment_required": "node-tool-readonly-v1",
    "native_git_readonly_containment_required": "git-readonly-v1",
    "native_vitest_readonly_containment_required": "vitest-readonly-v1",
    "native_node_test_readonly_containment_required": "node-test-readonly-v1",
    "native_pytest_readonly_containment_required": "pytest-readonly-v2",
}


def chain_reason(module: str) -> str:
    path = Path(__file__).resolve().parents[1] / f"rust/crates/guard-command/src/pretool/{module}.rs"
    body = path.read_text(encoding="utf-8").split("const REASON_TEXT: &str = concat!(", 1)[1].split("\n);", 1)[0]
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', body))


def _chain(receipt: dict[str, object]) -> str:
    if contained_expectation_reply({"route": receipt})["route"] != "workspace":
        return "reject"
    for module, kind in (("contained_publish", "publish"), ("contained_worktree_add", "worktree")):
        if receipt.get("reason_sha256") == hashlib.sha256(chain_reason(module).encode()).hexdigest():
            return kind
    return "sandbox"


def contained_expectation_reply(fields: object) -> dict[str, str]:
    """A stand-in resident's `contained_expectation` answer, for tests that fake every other reading.

    The table is the resident's, written out: a test that fakes the kinds still
    needs the receipt the planned run must carry. `contained_expectation.rs`
    owns the real one, and the Rust tests pin it.
    """

    assert isinstance(fields, dict)
    if "step" in fields:
        from codex_plugin_scanner.guard.runtime.contained_authority import AUTHORITY

        step = fields["step"]
        routes = AUTHORITY["transitions"]
        if step["issued"]:
            routes = routes["issued"]
        checked = contained_expectation_reply({key: value for key, value in fields.items() if key != "step"})
        return {"action": routes[step["mode"]].get(checked["outcome"], "reject")}
    if "evidence" in fields:
        request = fields["evidence"]
        role, current = request["role"], request["current"]
        if role == "chain":
            return {"evidence": _chain(current)}
        if role == "recheck":
            first = request["first"]
            if _chain(current) == "reject":
                return {"evidence": "reject"}
            same = (
                _chain(current) == _chain(first)
                and current["command_binding_digest"] == first["command_binding_digest"]
            )
            return {"evidence": "same" if same else "changed"}
        assert role in ("host", "windows_reader")
        action = current.get("policy_action")
        silent = action == "warn" and (
            current.get("reason_code") == "native_policy_warning"
            or (role == "windows_reader" and current.get("decision") == "allow")
        )
        allowed = (
            current.get("decision", current.get("permission_decision")) == "allow"
            and (action == "allow" or silent)
            and current.get("observe_mode", False) is False
        )
        return {"evidence": "allow" if allowed else "reject"}
    if "route" in fields:
        receipt = fields["route"]
        if receipt.get("observe_mode", False) is not False:
            return {"route": "other"}
        if receipt.get("decision") == "allow" and receipt.get("policy_action", "allow") == "allow":
            return {"route": "plain"}
        profile = receipt.get("required_execution_profile")
        if (
            receipt.get("decision") != "deny"
            or receipt.get("policy_action") != "sandbox-required"
            or not isinstance(profile, str)
        ):
            return {"route": "other"}
        digest = receipt.get("command_binding_digest")
        if (
            profile == "workspace-contained-v1"
            and receipt.get("reason_code") == "native_workspace_containment_required"
            and isinstance(digest, str)
            and digest
        ):
            return {"route": "workspace"}
        return {"route": "contained"}
    kind, plan_profile, command = fields["kind"], fields["plan_profile"], fields["command"]
    if kind == "inline_eval" and plan_profile == "node-eval-readonly-v1":
        # `contained_argv::program_name`: the platform's own file name, and an
        # `.exe` suffix dropped only on Windows.
        program = Path(str(command[0])).name if command else ""
        if os.name == "nt" and len(program) > 4 and program[-4:].lower() == ".exe":
            program = program[:-4]
        reason = (
            "native_bun_eval_readonly_containment_required"
            if program == "bun"
            else "native_node_eval_readonly_containment_required"
        )
    else:
        reason = _EXPECTATIONS[(kind, plan_profile)]
    if "check" not in fields:
        return {"reason": reason, "profile": _PROFILES[reason]}
    check = fields["check"]
    receipt = check["receipt"]
    if receipt.get("observe_mode", False) is not False:
        return {"outcome": "reject"}
    role = check["role"]
    action = receipt.get("policy_action")
    profile = _PROFILES[reason]
    if role == "package":
        reason, profile = "native_package_test_readonly_containment_required", "package-test-readonly-v1"
    elif role == "capability":
        verdict = receipt.get("decision", receipt.get("permission_decision"))
        warned = action == "warn" and receipt.get("reason_code") == "native_policy_warning"
        if verdict == "allow" and (action == "allow" or warned):
            return {"outcome": "accept"}
        if kind != "vitest" and (kind, plan_profile) != ("node_tool", "node-build-output-v1"):
            return {"outcome": "reject"}
        reason = _EXPECTATIONS[("vitest", None)]
        profile = _PROFILES[reason]
    else:
        assert role == "planned"
    if (
        receipt.get("decision") == "deny"
        and action == "sandbox-required"
        and receipt.get("reason_code") == reason
        and receipt.get("required_execution_profile") == profile
    ):
        return {"outcome": "accept"}
    pending = action == "block" and isinstance(receipt.get("approval_resume"), dict)
    if role != "capability" and (action in ("review", "sandbox-required") or pending):
        return {"outcome": "retry_wrapped"}
    return {"outcome": "reject"}


def git_links_reply(operation: str, fields: dict[str, object], expected: type) -> object:
    """A finished check of Git's data that found nothing."""
    if operation == "git_data_links_begin":
        return {"record": "/invented/note.json", "marker": None, "sentinel": None, "notes": []}
    assert operation == "git_data_links_settle" and fields["record"] == "/invented/note.json"
    return {"notes": []}


def stub_receipt_routes(monkeypatch: pytest.MonkeyPatch, *, base_plan: bool = False) -> None:
    """Keep mocked workspace launches independent of a running resident."""
    if base_plan:
        from codex_plugin_scanner.guard.runtime import restricted_workspace, restricted_workspace_git_links

        monkeypatch.setattr(restricted_workspace, "link_private_caches", lambda *_: None)
        monkeypatch.setattr(restricted_workspace_git_links, "restricted_native", git_links_reply)
    original = native_restricted_pytest.restricted_native

    def native(operation: str, fields: dict[str, object], expected: type) -> object:
        if operation == "contained_expectation" and ("route" in fields or "evidence" in fields):
            return contained_expectation_reply(fields)
        return original(operation, fields, expected)

    monkeypatch.setattr(native_restricted_pytest, "restricted_native", native)
