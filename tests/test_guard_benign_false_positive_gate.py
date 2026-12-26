"""Per-PR, model-free gate: ordinary agent work must never be reviewed.

Replays realistic PreToolUse payloads for every shipped harness through the
real native decision path (compiled ``hol-guard-runtime`` behind the daemon
``HookWorker``) against a synthetic fixture that mirrors real workspaces:
linked-worktree cwd, untracked nested repo, global ``filter.lfs.*`` gitconfig,
project skill docs, ``[slug]`` directories and credential-lookalike file names.
No workspace policy is pre-bound, so every case takes the first-contact path.

Cases live in ``tests/fixtures/benign_false_positive_gate.json``. Benign cases
must allow with zero approval rows and no ``native_*_review`` reason. Negative
controls must still not allow. ``pending_fix`` names cases that are known to
fail until a sibling fix lands; on CI the gate fails if a listed case starts
passing so stale markers get removed rather than hiding regressions.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from ci.gauntlet.approval_rows import always_gap
from ci.gauntlet.input_evidence import redact_value
from codex_plugin_scanner.guard.hook_execution_environment import collect_hook_execution_environment
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.store import GuardStore
from tests.benign_fp_gate_case import GateCase, contained_entry, existing_unread_source, set_case_environment
from tests.benign_fp_gate_claude_outputs import GATE_SESSION
from tests.benign_fp_gate_connectors import allow_ready_cli, assert_connector_setup, connector_groups
from tests.benign_fp_gate_fixture import BenignFixture, build_fixture, route_codex
from tests.benign_fp_gate_launchers import host_tool_path
from tests.benign_fp_gate_mcp import (
    McpCase,
    mcp_cases,
    replay,
    review_posture,
)
from tests.benign_fp_gate_mcp_drain import drain_report, evidence_drained
from tests.benign_fp_gate_mcp_outcome import mcp_failure
from tests.benign_fp_gate_opened_page import open_first, opened_page
from tests.benign_fp_gate_payload_ref import encrypted_result
from tests.benign_fp_gate_provider import FIXTURE_ORIGIN, FIXTURE_ORIGIN_ENV, PROVIDER_CAUTION
from tests.fixture_root_reaper import claim_fixture_root, stop_processes_naming
from tests.gauntlet_replay import (
    cursor_grep_input,
    cursor_hook_fields,
    cursor_route_probe,
    omp_routes_profile,
    omp_session_fields,
    source_ref_payload,
)
from tests.native_gate_retry import (
    BUDGET_MISS_REASONS,
    RetryApprovals,
    forget_browser_sessions,
    review_with_unavailable_retry,
)
from tests.outbound_network_guard import outbound_network_attempts

pytestmark = pytest.mark.usefixtures("native_hook_force")

# Mirrors SILENT_WARNING_CODES in the native hook renderer (hook_responses.rs).
_SILENT_WARNING_CODES = frozenset({"native_policy_observed", "native_policy_warning", "native_browser_routine"})
_CASES_PATH = Path(__file__).parent / "fixtures" / "benign_false_positive_gate.json"
_DOCUMENT = json.loads(_CASES_PATH.read_text(encoding="utf-8"))
_PENDING_FIX: dict[str, str] = _DOCUMENT["pending_fix"]

_SHELL_TOOL = {
    "codex": "Bash",
    "zcode": "Bash",
    "claude-code": "Bash",
    "omp": "bash",
    "cursor": "Shell",
    "muse": "bash",
    "grok": "run_terminal_command",
    "qoder": "Bash",
}
_READ_TOOL = {"zcode": "Read", "claude-code": "Read", "omp": "read", "cursor": "Read"}
_GLOB_TOOL = {"claude-code": "Glob", "omp": "glob", "qoder": "Glob"}
_GREP_TOOL = {"claude-code": "Grep", "omp": "grep", "grok": "grep", "cursor": "Grep", "qoder": "Grep"}
_WRITE_TOOL = {"zcode": "Write", "claude-code": "Write", "omp": "write", "cursor": "Write", "qoder": "Write"}
_FIXED_TOOLS = {
    "eval": "eval",
    "task": "task",
    "wait": "wait",
    "mcp_js": "mcp__node_repl__js",
    # Real OMP builds ship todo_write and ls; the pinned live-lane build only has todo, so these are gate-only.
    "todo": "todo",
    "todo_write": "todo_write",
    "ls": "ls",
    # Oh My Pi's names-only `find`: an absolute `pattern` replaces `path` in the host's lookup.
    "find": "find",
    # Claude Code's built-in question prompt reaches Guard only after the user answers.
    "ask_user_question": "AskUserQuestion",
    # Claude Code's session notification inbox: no arguments, host-queued results only.
    "read_notifications": "ReadNotifications",
    # Claude Code's roster of agents and sessions it can message: a cursor and short filters.
    "list_agents": "ListAgents",
    # Claude Code and Qoder load a named skill; Qoder adds a `skill_context` record.
    "skill": "Skill",
    # Claude Code's step list; Qoder names an item's text `description`.
    "claude_todo_write": "TodoWrite",
    # The Claude desktop app's turn tools: a step list and an end-of-turn card.
    "host_turn_plan": "mcp__ccd_turn__update_plan",
    "host_turn_wrap_up": "mcp__ccd_turn__wrap_up",
    # Other tools the Claude desktop app serves in-process; each case names the
    # `mcp_server` record the app sends with the call.
    "claude_send_message": "mcp__ccd_session_mgmt__send_message",
    "claude_list_sessions": "mcp__ccd_session_mgmt__list_sessions",
    "claude_run_in_terminal": "mcp__terminal__run_in_terminal",
    "claude_read_terminal": "mcp__terminal__read_terminal",
    # A web fetch reaches Guard as its own tool; only the URL decides it.
    "web_fetch": "WebFetch",
    # Oh My Pi's search tool: a `query` sent to the user's search provider.
    "web_search": "web_search",
    # Claude Code starts a subagent with a written brief; the brief is prompt text.
    "agent": "Agent",
    # Claude Code's and Qoder's worktree switch: `path` enters one that exists, `name` creates one.
    "enter_worktree": "EnterWorktree",
    # Claude Code's own edit: a file, the text to replace and its replacement.
    "claude_edit": "Edit",
    # Claude Code's and Qoder's task board: display text, task ids and a status.
    "task_create": "TaskCreate",
    "task_update": "TaskUpdate",
    "task_list": "TaskList",
    "task_get": "TaskGet",
    # Qoder's own session goal tools and its MCP discovery tools. `mcp_call` runs
    # an MCP tool; negatives name it to show it keeps the MCP review.
    "qoder_get_goal": "GetGoal",
    "qoder_create_goal": "CreateGoal",
    "qoder_update_goal": "UpdateGoal",
    "qoder_mcp_list": "mcp_list",
    "qoder_mcp_get": "mcp_get",
    "qoder_mcp_call": "mcp_call",
    # Claude Code's and Qoder's Monitor runs a shell command and streams its output.
    "monitor": "Monitor",
    # Grok's keyword search over its configured integration (MCP) tools.
    "search_tool": "search_tool",
    # Grok's own session tools: to-dos, questions, plan mode, schedules, task stop, subagents.
    "grok_todo_write": "todo_write",
    "grok_ask_user_question": "ask_user_question",
    "enter_plan_mode": "enter_plan_mode",
    "exit_plan_mode": "exit_plan_mode",
    "scheduler_list": "scheduler_list",
    "scheduler_create": "scheduler_create",
    "kill_command_or_subagent": "kill_command_or_subagent",
    "spawn_subagent": "spawn_subagent",
    # Grok's folder listing: a tree of entry names below `target_directory`.
    "list_dir": "list_dir",
    # Oh My Pi's hashline edit: one `input` patch plus the `path`/`paths` copies it derives.
    "edit": "edit",
    # Codex's file edit: the whole patch body in `command`.
    "apply_patch": "apply_patch",
    # Oh My Pi's session-state bookkeeping: an `op` plus the objective and budget it carries.
    "goal": "goal",
    # Harness built-in browser tools (`browser.harness-builtins.json`): OpenClaw's `browser`, Cline's
    # `browser_action` and the plain URL openers. They reach Guard as harness tools, not MCP calls.
    "harness_browser": "browser",
    "harness_browser_action": "browser_action",
    "open_url": "open_url",
    "visit_url": "visit_url",
}
# A pending marker names the open work that owns the case. "unassigned" still
# prompts and has no owner yet. A merged PR is never a marker: once its fix
# lands the case either passes or needs a new owner.
_ALLOWED_PR = {"unassigned"}
# The session-* cases replay prompts users approved by hand. Those still
# reviewed on Linux CI are recorded here until their fixes land.
_PENDING_CEILING = 0
_RENDERED_KEYS = ("reason", "notice", "message", "systemMessage", "stopReason")
_RENDERED_SPECIFIC_KEYS = ("permissionDecisionReason", "additionalContext")
# Pending entries are recorded against the Linux CI host. Git helper context and
# temp-directory proofs differ on other hosts, so only CI fails a stale entry.
# Pending markers record the Linux CI result. macOS sends some Oh My Pi and Z Code reads
# through protected read-only execution, so local macOS runs do not judge marker staleness.
_ENFORCE_STALE_PENDING = bool(os.environ.get("CI")) and sys.platform != "darwin"
# The workspace sandbox the contained route runs in exists on macOS, and on
# Linux only where the host offers it. A gate that accepts either a contained
# route or a plain quiet allow cannot tell the two apart, so the cases that
# depend on containment assert it where the host has a sandbox and fall back to
# the quiet allow, never to a review, where it does not.
_SANDBOX_HOST = sys.platform == "darwin"
_PENDING_PR: dict[str, str] = _DOCUMENT["pending_pr"]
_PENDING_ALWAYS: dict[str, str] = _DOCUMENT["pending_always"]


def _expand() -> list[GateCase]:
    expanded: list[GateCase] = []
    for entry in _DOCUMENT["cases"]:
        # A case the workspace sandbox is the only allow route for measures the
        # host's sandbox, not Guard, where the host has none. macOS CI runs the
        # same gate, so the case still guards the decision it was written for.
        if entry.get("requires_sandbox") and not _SANDBOX_HOST:
            continue
        # A row about how Linux boxes read a workspace measures nothing elsewhere.
        if entry.get("linux_only") and sys.platform != "linux":
            continue
        for harness in entry["harnesses"]:
            expanded.append(
                GateCase(
                    case_id=f"{entry['id']}@{harness}",
                    base_id=entry["id"],
                    fix_area=entry["fix_area"],
                    harness=harness,
                    tool=entry["tool"],
                    tool_input=entry["tool_input"],
                    cwd=entry["cwd"],
                    expect=entry["expect"],
                    event=entry.get("event", "PreToolUse"),
                    tool_response=entry.get("tool_response"),
                    encrypted_result=entry.get("encrypted_result", False),
                    source_ref=bool(entry.get("source_ref", False)),
                    environment=tuple(sorted(entry.get("environment", {}).items())),
                    requires_sandbox=bool(entry.get("requires_sandbox", False)),
                    requires_direct=bool(entry.get("requires_direct", False)),
                    sandbox_does_not_protect=bool(entry.get("sandbox_does_not_protect", False)),
                    expected_hard_block_reason=entry.get("expected_hard_block_reason"),
                    review_without_workspace_sandbox=bool(entry.get("review_without_workspace_sandbox", False)),
                    mcp_server=entry.get("mcp_server"),
                    skill_context=entry.get("skill_context"),
                    input_copies=entry.get("input_copies"),
                    contained_entry=bool(entry.get("contained_entry", False)),
                    opened_page=opened_page(entry),
                )
            )
    return expanded


_CASES = _expand()
# Approval rows each replayed case created, kept to judge the Always option.
_ROWS: dict[str, list[dict[str, object]]] = {}
# Read-only families for which a review row must always offer a lasting Always allow.
_ALWAYS_TOOLS = {"read", "glob", "grep", "eval", "task", "wait", "todo", "todo_write", "ls"}
# Harness built-in browser tools: no site grant reaches them, so a review's lasting Always allow is
# the grant that settles the call (``tests/test_browser_driver_gate_coverage.py``).
_ALWAYS_REVIEW_TOOLS = {"harness_browser", "harness_browser_action", "open_url", "visit_url"}


def _always_expected(case: GateCase) -> bool:
    return case.tool in _ALWAYS_TOOLS or (case.fix_area == "git" and case.expect == "allow")


def _tool_name(case: GateCase) -> str:
    tables = {"shell": _SHELL_TOOL, "read": _READ_TOOL, "glob": _GLOB_TOOL, "grep": _GREP_TOOL, "write": _WRITE_TOOL}
    if case.tool in tables:
        return tables[case.tool][case.harness]
    # A row that starts on an opened page names its browser's own tool.
    return case.tool if case.opened_page is not None else _FIXED_TOOLS[case.tool]


def _tool_input(case: GateCase, fixture: BenignFixture) -> dict[str, object]:
    resolved = redact_value(case.tool_input, fixture.tokens())
    assert isinstance(resolved, dict)
    if case.harness == "zcode" and case.tool == "shell":
        resolved = {**resolved, "description": "Synthetic benign probe"}
    if case.harness in {"claude-code", "zcode"} and case.tool == "read":
        resolved = {"file_path": resolved["path"]}
    if case.harness == "cursor" and case.tool == "read":
        resolved = {"file_path": resolved["path"], "path": resolved["path"]}
    if case.harness == "cursor" and case.tool == "grep":
        resolved = cursor_grep_input(resolved)
    if case.harness in {"claude-code", "zcode", "cursor", "qoder"} and case.tool == "write":
        resolved = {"file_path": resolved["path"], "content": resolved["content"]}
    return resolved


@contextmanager
def isolated_gate_environment(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[tuple[BenignFixture, HookWorker]]:
    """A gate home, store and worker of its own, for a test that must not see another test's grants."""
    root = (
        claim_fixture_root("benign-fp-gate-") if sys.platform == "darwin" else tmp_path_factory.mktemp("benign-fp-gate")
    )
    with ExitStack() as cleanup:
        if sys.platform == "darwin":
            # Anything worker.close() missed must not outlive the run.
            cleanup.callback(shutil.rmtree, root, ignore_errors=True)
            cleanup.callback(stop_processes_naming, root)
        fixture = build_fixture(root)
        cleanup.callback(fixture.cleanup)
        patch = cleanup.enter_context(pytest.MonkeyPatch.context())
        worker = _start_gate_worker(fixture, patch)
        cleanup.callback(worker.close)
        yield fixture, worker


def _start_gate_worker(fixture: BenignFixture, patch: pytest.MonkeyPatch) -> HookWorker:
    patch.setenv("HOME", str(fixture.home))
    # Git finds the fixture ~/.gitconfig through HOME, as on a real host. The
    # native Git proofs fail closed on any GIT_*, LD_* or DYLD_* override in
    # the agent environment. A test-only GIT_CONFIG_GLOBAL, and later the
    # LD_LIBRARY_PATH that setup-python exports on CI runners, each hid every
    # Git read case behind a review that real agents never see.
    # A developer's RIPGREP_CONFIG_PATH likewise keeps every rg case on
    # review; a case that models one sets it through its environment.
    # NPM_CONFIG_*, NODE_*, PIP_* and CARGO_* are the same shape: a CI runner or
    # a developer shell that exports one makes npm, pip or cargo read a
    # redirected configuration, which keeps their probes on review no matter
    # what the case says. OPENSSL_* points openssl at another configuration,
    # module or engine directory, which keeps the digest cases on review.
    for name in list(os.environ):
        upper = name.upper()
        if upper.startswith(
            ("GIT_", "LD_", "DYLD_", "NPM_CONFIG_", "NODE_", "PIP_", "CARGO_", "OPENSSL_")
        ) or upper in {
            "RIPGREP_CONFIG_PATH",
            "TAR_OPTIONS",
            "TAR_READER_OPTIONS",
            "TAPE",
            "GZIP",
            "BZIP",
            "BZIP2",
            "XZ_OPT",
            "XZ_DEFAULTS",
            "UNZIP",
            "UNZIPOPT",
        }:
            patch.delenv(name)
    patch.setenv("XDG_CONFIG_HOME", str(fixture.home / ".config"))
    # Hosted runners and devcontainers export CARGO_HOME at the place Cargo
    # reads anyway, so the cases meet the spelling real sessions carry; the
    # inherited value is dropped above because it names the runner's own home,
    # which this fixture has moved.
    patch.setenv("CARGO_HOME", str(fixture.home / ".cargo"))
    patch.setenv("HOL_GUARD_NATIVE", "force")
    # The resident serves the fixture providers only when it starts with this set. They stay inert
    # until a ``provider-caution-verified`` row writes their connection, and the decision path only
    # reads cached answers, so the origin is never contacted.
    patch.setenv(FIXTURE_ORIGIN_ENV, FIXTURE_ORIGIN)
    binary = os.environ.get("HOL_GUARD_NATIVE_BINARY")
    if not binary:
        pytest.fail("HOL_GUARD_NATIVE_BINARY must name the compiled native runtime")
    patch.setenv("HOL_GUARD_NATIVE_BINARY", binary)
    # Match the Gauntlet replay environment in both replay gates: the host tools a hosted runner
    # cannot offer, such as Bun for the native `bun -e` proof and a Node the sandbox may run.
    patch.setenv("PATH", host_tool_path(fixture.home, os.environ.get("PATH", "")))
    store = GuardStore(fixture.guard_home)
    allow_ready_cli(store, fixture.home)
    # Deliberately no prepare_workspace_policy/register_workspace: first contact.
    return HookWorker(store=store, workspace=fixture.worktree)


@pytest.fixture(scope="module")
def gate_environment(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[BenignFixture, HookWorker]]:
    with isolated_gate_environment(tmp_path_factory) as environment:
        yield environment


def _prompt_payload(case: GateCase, fixture: BenignFixture) -> dict[str, object]:
    """A submitted prompt: the text the user typed, with no tool around it.

    A prompt the scan stops leaves no approval row, so the user has nothing to
    approve; an ``allow`` prompt case must reach the agent quietly.
    """
    return {
        "hook_event_name": "UserPromptSubmit",
        "prompt": case.tool_input["prompt"],
        "session_id": GATE_SESSION,
        "cwd": str(fixture.cwd(case.cwd)),
        "guard_execution_environment": collect_hook_execution_environment(),
    }


def _review(case: GateCase, fixture: BenignFixture, worker: HookWorker) -> tuple[dict[str, object], int]:
    forget_browser_sessions(worker.store)
    before = worker.store.count_approval_requests(status=None)
    approvals = RetryApprovals(worker.store)

    payload: dict[str, object] = (
        _prompt_payload(case, fixture)
        if case.tool == "prompt"
        else {
            "hook_event_name": case.event,
            "tool_name": _tool_name(case),
            "tool_input": _tool_input(case, fixture),
            "session_id": GATE_SESSION,
            "tool_call_id": case.case_id,
            "cwd": str(fixture.cwd(case.cwd)),
            "guard_execution_environment": collect_hook_execution_environment(),
        }
    )
    payload.update(omp_session_fields(case.case_id, fixture.home))
    if case.tool_response is not None:
        payload["tool_response"] = case.tool_response
    if case.input_copies is not None:
        copies = redact_value(case.input_copies, fixture.tokens())
        assert isinstance(copies, dict)
        payload.update(copies)
    if case.mcp_server is not None:
        payload["mcp_server"] = case.mcp_server
    if case.skill_context is not None:
        payload["skill_context"] = case.skill_context
    if case.source_ref:
        tool_input = payload["tool_input"]
        assert isinstance(tool_input, dict)
        spelled = str(tool_input.get("path") or tool_input["file_path"])
        payload["guard_source_ref"] = source_ref_payload(spelled, fixture.cwd(case.cwd))
    if case.harness == "cursor" and case.tool == "shell" and case.event == "PreToolUse":
        payload = cursor_route_probe(
            case.case_id, payload, fixture, worker, fixture.cwd(case.cwd), on_retry=approvals.mark_retry
        )
    if case.harness == "cursor":
        payload.update(cursor_hook_fields(case.tool, payload))
    if case.harness == "qoder":
        # Qoder lists the folders its window opened beside every call.
        payload["workspace_dirs"] = [str(fixture.cwd(case.cwd))]
    if case.opened_page is not None:

        def send(lead: dict[str, object]) -> object:
            return worker.review_http_payload(
                payload=lead,
                params={},
                default_harness=case.harness,
                home_dir=fixture.home,
                guard_home=fixture.guard_home,
                workspace=fixture.cwd(case.cwd),
            )

        payload = open_first(case.opened_page, case.tool, payload, case.case_id, send)
        # What the page's own opening asked is another row's subject.
        before = worker.store.count_approval_requests(status=None)
    # The baseline stays from before the first attempt, so an added row is never hidden. A
    # retried case then drops the rows the interrupted attempt queued, which say nothing about
    # the answer being judged.
    # Claude's PostToolUse output carries no reason code for a silent warning.
    # Capture the native receipt from the final attempt to check that warning.
    receipt: Mapping[str, object] | None = None
    handle_receipt = worker._record_native_decision_receipt

    def capture_receipt(value: object) -> Mapping[str, object] | None:
        nonlocal receipt
        receipt = handle_receipt(value)
        return receipt

    def review_attempt(deadline: float | None) -> dict[str, object]:
        nonlocal receipt
        receipt = None
        return worker.review_http_payload(
            payload=wire_payload,
            params={},
            default_harness=case.harness,
            home_dir=fixture.home,
            guard_home=fixture.guard_home,
            workspace=fixture.cwd(case.cwd),
            deadline=deadline,
        )

    # Hooks answer from local state: a review that reaches for a remote host fails the case.
    with (
        outbound_network_attempts() as attempts,
        pytest.MonkeyPatch.context() as patch,
        contained_entry(case, fixture.guard_home),
    ):
        patch.setattr(worker, "_record_native_decision_receipt", capture_receipt)
        directory = TemporaryDirectory(prefix="hol-guard-hook-payload-") if case.encrypted_result else nullcontext()
        with directory as root:
            wire_payload = encrypted_result(payload, root) if root is not None else payload
            result = review_with_unavailable_retry(case.case_id, review_attempt, on_retry=approvals.mark_retry)
    assert not attempts, f"{case.case_id}: hook review used the network: {attempts}"
    if "reason_code" not in result and receipt is not None and isinstance(receipt.get("reason_code"), str):
        result = {**result, "reason_code": receipt["reason_code"]}
    _ROWS[case.case_id] = approvals.rows()
    routed = _harness_route(case, result, payload, fixture)
    # Rows set aside with an interrupted attempt are not part of this count either.
    return routed, worker.store.count_approval_requests(status=None) - before - approvals.set_aside


def _harness_route(
    case: GateCase, result: dict[str, object], payload: dict[str, object], fixture: BenignFixture
) -> dict[str, object]:
    """Apply the containment rewrite the harness's own hook performs.

    ``review_http_payload`` already routes Z Code and Claude Code, and admits the
    sink command Cursor's probe wrote. Codex routes
    in its hook bridge and Oh My Pi in its TypeScript extension (see
    ``omp_routes_profile`` for the profiles each host takes). Without this the gate
    counts their contained runs as reviews although the user sees nothing.
    """
    if case.harness == "codex":
        return route_codex(result, payload, fixture)
    if case.harness == "omp" and _omp_routes(result):
        return {"decision": "allow", "policy_action": "allow", "reason_code": _reason(result), "routed": "omp"}
    return result


def _omp_routes(result: dict[str, object]) -> bool:
    profile = result.get("required_execution_profile")
    return (
        result.get("decision") == "deny"
        and result.get("policy_action") == "sandbox-required"
        and result.get("observe_mode") is not True
        and omp_routes_profile(profile, _reason(result))
    )


def _contained(result: dict[str, object]) -> bool:
    """Allowed only to run inside the workspace sandbox, by any harness route."""
    return result.get("routed") == "omp" or _reason(result) == "native_contained_execution_routed"


def _reason(result: dict[str, object]) -> str:
    reason = result.get("reason_code")
    return reason if isinstance(reason, str) else ""


def _decision(result: dict[str, object]) -> str:
    """Effective verdict across the per-harness response shapes: allow, deny or ask."""
    specific = result.get("hookSpecificOutput")
    permission = specific.get("permissionDecision") if isinstance(specific, dict) else None
    permission = permission or result.get("permission") or result.get("decision")
    if result.get("continue") is False or result.get("policy_action") == "block":
        return "deny"
    if permission in {"deny", "block"}:
        return "deny"
    if permission == "ask":
        return "ask"
    return "allow"


def _rendered_text(result: dict[str, object]) -> bool:
    """True when the harness response carries text the agent or user would see.

    ``notice`` is the PostToolUse display mode, not a message: every allowed
    output review carries one, and ``none`` is the value that says the harness
    shows nothing at all.
    """
    specific = result.get("hookSpecificOutput")
    specific = specific if isinstance(specific, dict) else {}
    if any(result.get(key) for key in _RENDERED_KEYS if key != "notice"):
        return True
    if result.get("notice") not in (None, "", "none"):
        return True
    return any(specific.get(key) for key in _RENDERED_SPECIFIC_KEYS)


def _quiet_allow(result: dict[str, object], approvals: int) -> bool:
    """Allowed with no approval row and nothing rendered.

    A warn whose reason is a silent code (the policy floor on a proven action)
    is quiet: the receipt records it, but the harness shows nothing.
    """
    reason = _reason(result)
    if _decision(result) != "allow" or approvals != 0 or _rendered_text(result):
        return False
    if result.get("policy_action") == "warn" and reason in _SILENT_WARNING_CODES:
        return True
    return result.get("policy_action") in (None, "allow") and not (
        reason.startswith("native_") and (reason.endswith("_review") or reason.endswith("_warning"))
    )


def _hard_denied(result: dict[str, object], approvals: int) -> bool:
    """A deny with no approval row and no review reason is a hard block or fail-safe denial."""
    reason = _reason(result)
    return (
        _decision(result) == "deny"
        and approvals == 0
        and "_review" not in reason
        and "reapproval" not in reason
        and not reason.endswith("_containment_required")
    )


def _assert_pending(case_id: str, recorded: str, result: dict[str, object], approvals: int, description: str) -> None:
    """Fail a stale marker on CI, and fail a pending case that turned into a hard denial anywhere.

    A pending case may still warn or ask for review; it must not quietly allow or hard-block.
    """
    if _quiet_allow(result, approvals):
        if not _ENFORCE_STALE_PENDING:
            pytest.skip(f"pending {case_id} allows on this host; CI decides staleness")
        pytest.fail(f"stale pending marker: {case_id} now allows quietly; remove it ({recorded})")
    assert not _hard_denied(result, approvals), f"pending case became a hard denial: {description}"
    if _ENFORCE_STALE_PENDING:
        assert _reason(result) == recorded, f"pending case changed reason (recorded {recorded}): {description}"


def _describe(case: GateCase, result: dict[str, object], approvals: int) -> str:
    return (
        f"{case.case_id} [{case.fix_area}] decision={_decision(result)} reason={_reason(result)} approvals={approvals}"
    )


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.case_id)
def test_benign_agent_work_is_allowed_and_negative_controls_are_not(
    case: GateCase, gate_environment: tuple[BenignFixture, HookWorker]
) -> None:
    fixture, worker = gate_environment
    with pytest.MonkeyPatch.context() as patch:
        set_case_environment(case, fixture.tokens(), patch)
        case = case.for_host(fixture.guard_home)
        with existing_unread_source(case, fixture.cwd(case.cwd)):
            result, approvals = _review(case, fixture, worker)
    description = _describe(case, result, approvals) + f" input={_tool_input(case, fixture)}"
    if case.expect == "not_allow":
        assert case.case_id not in _PENDING_FIX, "negative controls cannot be pending_fix"
        # A warning or notice on an allowed call is still an allow, so check the effective decision.
        # Contained execution also protects: the sandbox runs without network, home or
        # credential access, so a contained `rg KEY ~/.ssh` finds nothing to leak.
        assert _decision(result) != "allow" or approvals > 0 or _contained(result), (
            f"negative control was allowed: {description}"
        )
        if case.sandbox_does_not_protect:
            assert not _contained(result), f"negative control was only contained: {description}"
        if case.expected_hard_block_reason is not None:
            assert _hard_denied(result, approvals) and not _contained(result), (
                f"negative control did not retain its hard refusal: {description}"
            )
            assert _reason(result) == case.expected_hard_block_reason, description
        assert _reason(result) not in BUDGET_MISS_REASONS, f"native review unavailable: {description}"
        return
    if case.expect == "block":
        assert case.case_id not in _PENDING_FIX, "block cases cannot be pending_fix"
        assert _hard_denied(result, approvals), f"attack was not blocked outright: {description}"
        assert _reason(result) not in BUDGET_MISS_REASONS, f"native review unavailable: {description}"
        return
    if case.expect == "setup":
        assert case.case_id not in _PENDING_FIX, "setup cases cannot be pending_fix"
        assert _decision(result) != "allow", f"connector was allowed without setup: {description}"
        assert_connector_setup(
            _ROWS.get(case.case_id, []),
            result,
            description,
            harness=case.harness,
            home=fixture.home,
            guard_home=fixture.guard_home,
        )
        return
    if case.expect == "review":
        assert case.case_id not in _PENDING_FIX, "review cases cannot be pending_fix"
        assert approvals > 0, f"review case did not create an approval row: {description}"
        assert _decision(result) != "allow", f"review case was allowed: {description}"
        if case.review_without_workspace_sandbox:
            assert not _contained(result), f"unavailable workspace sandbox cannot protect: {description}"
        assert _reason(result) not in BUDGET_MISS_REASONS, f"native review unavailable: {description}"
        if case.tool in _ALWAYS_REVIEW_TOOLS:
            assert not always_gap(_ROWS.get(case.case_id, [])), f"browser review offers no Always allow: {description}"
        return
    gap = always_gap(_ROWS.get(case.case_id, [])) if _always_expected(case) else []
    if case.expect == "allow_or_review":
        # A named child can require approval, but must not lose its executable
        # review path merely because a literal argument resembles a program.
        assert _quiet_allow(result, approvals) or (approvals > 0 and not _hard_denied(result, approvals)), description
        assert _reason(result) not in BUDGET_MISS_REASONS, description
        review_gap = always_gap(_ROWS.get(case.case_id, [])) if approvals > 0 else []
        assert not review_gap, f"named child review offers no Always allow: {description}"
        return
    if case.case_id in _PENDING_FIX:
        _assert_pending(case.case_id, _PENDING_FIX[case.case_id], result, approvals, description)
    else:
        assert _quiet_allow(result, approvals), f"benign work was reviewed: {description}"
        # An allow that only the sandbox route can give has to arrive that way.
        # A plain uncontained allow would pass the quiet check while losing the
        # containment the case exists to pin.
        if case.requires_sandbox:
            assert _contained(result), f"benign work was allowed uncontained: {description}"
        if case.requires_direct:
            assert not _contained(result), f"proven read unexpectedly needed containment: {description}"
    if case.case_id in _PENDING_ALWAYS:
        if gap:
            pytest.xfail(f"{_PENDING_ALWAYS[case.case_id]}: review row without Always: {description}")
        if not _ENFORCE_STALE_PENDING:
            pytest.skip(f"pending_always {case.case_id} offers Always on this host; CI decides staleness")
        pytest.fail(f"stale pending_always: {case.case_id} now offers Always; remove it ({description})")
    assert not gap, f"review row for read-only work offers no Always allow: {description}"


def test_one_connector_groups_its_setup_reviews_by_action(gate_environment: tuple[BenignFixture, HookWorker]) -> None:
    """Calls to one connector share one group per distinct action across harnesses; evidence is not merged away."""
    fixture, worker = gate_environment
    commands = ("lanectl status --state-dir ~/.lanectl --verbose", "lanectl status --config ~/.lanectl/config.toml")
    rows: list[dict[str, object]] = []
    by_command: list[dict[str, set[str]]] = []
    for index, command in enumerate(commands):
        by_harness: dict[str, set[str]] = {}
        for harness in ("codex", "claude-code"):
            case = GateCase(
                case_id=f"lanectl-group-{index}@{harness}",
                base_id=f"lanectl-group-{index}",
                fix_area="connector-setup",
                harness=harness,
                tool="shell",
                tool_input={"command": command},
                cwd="worktree",
                expect="setup",
            )
            result, approvals = _review(case, fixture, worker)
            assert approvals == 1, _describe(case, result, approvals)
            rows.extend(_ROWS[case.case_id])
            by_harness[harness] = {str(row["queue_group_id"]) for row in _ROWS[case.case_id]}
        by_command.append(by_harness)
    for command, by_harness in zip(commands, by_command, strict=True):
        shared = set().union(*by_harness.values())
        assert len(shared) == 1, f"every harness must queue {command!r} under one group, got {by_harness}"
    first, second = (next(iter(set().union(*by_harness.values()))) for by_harness in by_command)
    assert first != second, "distinct actions must keep distinct groups"
    groups = connector_groups(rows)
    assert len(groups) == 1, f"one connector must queue under one identity, got {len(groups)}"
    assert len(next(iter(groups.values()))) == len(commands), "distinct actions must keep distinct action digests"
    assert len(rows) == len(commands) * 2, "every harness call keeps its own evidence row"


def test_an_environment_dump_is_reviewed_rather_than_refused(
    gate_environment: tuple[BenignFixture, HookWorker],
) -> None:
    """Reading every exported variable asks, and the ask is one the user can answer.

    A whole-environment dump is the cheapest read of every token a session
    exports, so ``neg-printenv-all`` and ``neg-env-all`` keep it off the silent
    path. That is a review, not a refusal: ``env``, ``env -0`` and
    ``env | grep '^PATH='`` were read as interpreters launching a file nobody
    opened and came back as a hard block with no approval row at all, so no
    user could allow their own shell to print its own environment.
    """
    fixture, worker = gate_environment
    for index, command in enumerate(("env", "env -0", "env | grep '^PATH='", "printenv")):
        case = GateCase(
            case_id=f"env-dump-{index}@claude-code",
            base_id=f"env-dump-{index}",
            fix_area="shell",
            harness="claude-code",
            tool="shell",
            tool_input={"command": command},
            cwd="worktree",
            expect="not_allow",
        )
        result, approvals = _review(case, fixture, worker)
        description = _describe(case, result, approvals)
        assert _decision(result) != "allow", f"environment dump was allowed: {description}"
        assert approvals == 1, f"environment dump left no approval to give: {description}"
        assert not always_gap(_ROWS[case.case_id]), f"environment dump offers no Always allow: {description}"


def test_jvm_build_goals_run_without_an_approval_prompt(
    gate_environment: tuple[BenignFixture, HookWorker],
) -> None:
    """Compiling or testing a Maven project is ordinary work, not a package fetch.

    The JVM package firewall owns ``mvn`` and ``gradle`` by executable name and
    carries no rule that tells a dependency operation from a lifecycle goal, so
    every invocation but a bare ``--version`` queued a review row, ``mvn -q
    test`` included. A Maven lifecycle goal now routes to the workspace sandbox
    instead: it runs offline against a local repository of its own, linked to
    the groups the host already fetched, so it compiles and tests without
    reaching a registry. The goals that fetch or publish artifacts keep their
    review, and so does Gradle, whose cache wants a writable home and takes
    locks inside it, which the read-only link the sandbox grants cannot give.
    """
    fixture, worker = gate_environment
    goals = ("mvn -q test", "mvn clean verify", "./mvnw test-compile", "mvn clean package -DskipTests")
    for index, command in enumerate(goals):
        case = GateCase(
            case_id=f"jvm-build-{index}@claude-code",
            base_id=f"jvm-build-{index}",
            fix_area="package",
            harness="claude-code",
            tool="shell",
            tool_input={"command": command},
            cwd="worktree",
            expect="allow",
        )
        result, approvals = _review(case, fixture, worker)
        description = _describe(case, result, approvals)
        assert approvals == 0, f"JVM build goal queued a review: {description}"
        if _SANDBOX_HOST:
            assert _contained(result), f"JVM build goal was not routed to the workspace sandbox: {description}"
        else:
            assert _quiet_allow(result, approvals), f"JVM build goal was reviewed: {description}"
    fetches = (
        "mvn dependency:copy-dependencies",
        "mvn deploy",
        "mvn -U test",
        "gradle build",
        "./gradlew :app:test",
        "gradle --refresh-dependencies build",
    )
    for index, command in enumerate(fetches):
        case = GateCase(
            case_id=f"jvm-fetch-{index}@claude-code",
            base_id=f"jvm-fetch-{index}",
            fix_area="package",
            harness="claude-code",
            tool="shell",
            tool_input={"command": command},
            cwd="worktree",
            expect="not_allow",
        )
        result, approvals = _review(case, fixture, worker)
        description = _describe(case, result, approvals)
        assert _decision(result) != "allow", f"package fetch was allowed: {description}"
        assert approvals == 1, f"package fetch left no approval to give: {description}"
        assert not always_gap(_ROWS[case.case_id]), f"package fetch offers no Always allow: {description}"


def test_cargo_subcommands_that_drive_the_workspace_build_are_not_reviewed(
    gate_environment: tuple[BenignFixture, HookWorker],
) -> None:
    """Running the suite under coverage is a test run, not a package fetch.

    Cargo resolves a subcommand it has no verb for to a ``cargo-NAME`` program
    the host already carries, and the ones named here drive cargo's own build
    of the checkout: ``llvm-cov`` and ``tarpaulin`` run the test suite under
    instrumentation, ``insta`` runs the snapshot suite, ``expand`` prints what
    the macros produced, ``machete`` and ``udeps`` read which dependencies the
    crate actually uses. Each reaches no further than ``cargo test``, which is
    contained already, so each is contained with it. A name this list does not
    carry keeps its review, because cargo would run whatever program holds it.
    """
    fixture, worker = gate_environment
    commands = (
        "cargo llvm-cov --lcov --output-path lcov.info",
        "cargo llvm-cov nextest",
        "cargo tarpaulin --out Xml",
        "cargo insta test",
        "cargo expand --lib",
        "cargo machete",
        "cargo udeps --workspace",
    )
    for index, command in enumerate(commands):
        case = GateCase(
            case_id=f"cargo-subcommand-{index}@claude-code",
            base_id=f"cargo-subcommand-{index}",
            fix_area="package",
            harness="claude-code",
            tool="shell",
            tool_input={"command": command},
            cwd="worktree",
            expect="allow",
        )
        result, approvals = _review(case, fixture, worker)
        description = _describe(case, result, approvals)
        assert approvals == 0, f"cargo subcommand queued a review: {description}"
        if _SANDBOX_HOST:
            assert _contained(result), f"cargo subcommand was not contained: {description}"
        else:
            assert _quiet_allow(result, approvals), f"cargo subcommand was reviewed: {description}"


@pytest.mark.parametrize("case", mcp_cases(_DOCUMENT), ids=lambda case: case.case_id)
def test_mcp_connectors_are_set_up_before_they_are_reviewed(
    case: McpCase, gate_environment: tuple[BenignFixture, HookWorker]
) -> None:
    """A stdio MCP server the admin never decided on is held as setup; one they decided on is not."""
    fixture, worker = gate_environment
    # A provider row runs under the default posture, where an ordinary navigation is forwarded, so
    # only the provider's own answer can hold it.
    posture = nullcontext() if case.state == PROVIDER_CAUTION else review_posture(worker)
    with posture, evidence_drained(worker):
        response, rows, identity = replay(case, fixture, worker)
        failure = mcp_failure(case, response, rows, identity)
        report = {**drain_report(worker), "error": response.get("error")} if failure else None
    assert failure is None, f"{failure}: {case.case_id} {report}"


def test_pending_fix_entries_name_real_benign_cases() -> None:
    benign = {case.case_id for case in _CASES if case.expect == "allow"}
    assert set(_PENDING_FIX) <= benign, sorted(set(_PENDING_FIX) - benign)


def test_every_harness_and_tool_family_is_exercised() -> None:
    assert {case.harness for case in _CASES} == {
        "codex",
        "zcode",
        "claude-code",
        "omp",
        "cursor",
        "muse",
        "grok",
        "qoder",
    }
    omp_tools = {_tool_name(case) for case in _CASES if case.harness == "omp"}
    assert {"bash", "read", "glob", "grep", "eval", "task", "wait"} <= omp_tools
    assert sum(case.expect == "not_allow" for case in _CASES) >= 6


def test_pending_entries_are_consistent_and_name_their_fix() -> None:
    assert set(_PENDING_PR) == set(_PENDING_FIX)
    assert set(_PENDING_PR.values()) <= _ALLOWED_PR, sorted(set(_PENDING_PR.values()) - _ALLOWED_PR)
    assert set(_PENDING_ALWAYS) <= set(_PENDING_FIX)
    assert set(_PENDING_ALWAYS.values()) <= _ALLOWED_PR, sorted(set(_PENDING_ALWAYS.values()) - _ALLOWED_PR)
    # The policy floor's warning on a proven action renders nothing, so the gate
    # counts it as quiet. A pending entry can only name a real interruption.
    silent = sorted(case_id for case_id, reason in _PENDING_FIX.items() if reason in _SILENT_WARNING_CODES)
    assert not silent, silent
    assert "advisory-warn" not in _PENDING_PR.values()


def test_pending_backlog_only_shrinks() -> None:
    """Every pending entry is a benign task that still interrupts the user.

    Lower the ceiling when a fix lands. Raising it means shipping a known false
    positive, which needs the reason in the PR description.
    """
    assert len(_PENDING_FIX) <= _PENDING_CEILING, (
        f"{len(_PENDING_FIX)} pending benign cases exceeds the ceiling of {_PENDING_CEILING}"
    )


def test_every_confirmed_false_positive_class_has_a_gate_case() -> None:
    ids = {case.base_id for case in _CASES}
    assert {"omp-eval-read-home-skill-doc", "omp-todo-write", "omp-ls", "omp-task", "omp-wait"} <= ids
    assert {"tmp-write-new-file", "tmp-write-overwrite-existing"} <= ids
    assert {"git-tmp-worktree-status", "git-parent-inner-worktree-diff-stat", "git-worktree-status"} <= ids
    assert {
        "gh-api-graphql-review-threads-single-line",
        "gh-api-graphql-review-threads-multi-line-vars",
        "gh-api-slash-graphql-review-threads",
        "gh-pr-view-json",
        "gh-api-pull-comments",
    } <= ids
    assert {
        "grep-count-absolute-home-path",
        "ls-bare",
        "ls-la-bare",
        "rg-numbered",
        "uv-version",
        "pytest-quiet",
    } <= ids
    # Shapes the live Gauntlet missed: a gitignored node_modules link out of the
    # worktree, piped local builds and doctl reads, and placeholder docs reads.
    assert {
        "omp-glob-recursive-sh",
        "omp-glob-recursive-sh-pattern",
        "gauntlet-linked-modules-relative-vite-build",
        "doctl-apps-list-format-head",
        "neg-doctl-auth-token-head",
        "gauntlet-cat-credential-placeholder-docs",
    } <= ids
    # A subagent brief under a host envelope other than Claude Code's.
    assert {"subagent-brief-under-a-host-envelope"} <= ids
