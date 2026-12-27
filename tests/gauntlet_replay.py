"""Model-free replay lane of the Gauntlet: recorded hook payload shapes through the native hook path.

Judging is the Gauntlet's own interruption rule, not a looser one: an ordinary-work case passes only
when Guard answers with no decision other than allow, renders no warning or reason text, and creates
no approval row. A review-by-design action instead passes when its approval row offers an
exact-action Always allow. Cases come from ``tests/fixtures/gauntlet_replay_cases.json`` plus every
benign case of the existing false-positive gate (read only), replayed for each harness and for Pi.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ci.gauntlet.approval_rows import offers_always
from ci.gauntlet.eval_shell import protection_block_failure
from ci.gauntlet.fixtures import LFS_GITCONFIG
from ci.gauntlet.host_process import realistic_environment
from ci.gauntlet.interruptions import observation_interruptions
from tests.benign_fp_gate_connectors import connector_setup_failure
from tests.benign_fp_gate_git import signed_checkout_include
from tests.benign_fp_gate_opened_page import OpenedPage, opened_page
from tests.gauntlet_replay_expectations import browser_review_failure, gate_expectation, review_failure
from tests.native_gate_retry import BUDGET_MISS_REASONS, PROBE_DAEMON_REVIEWED_REASONS, review_with_unavailable_retry
from tests.pi_extension_template import CONTAINED_TEST_HELPERS_SOURCE

FIXTURES = Path(__file__).parent / "fixtures"
REPLAY_DOCUMENT = json.loads((FIXTURES / "gauntlet_replay_cases.json").read_text(encoding="utf-8"))
# Keep focused regressions separate from the pre-existing legacy corpus.
OMP_BROWSER_REPLAY = json.loads((FIXTURES / "gauntlet_replay_omp_browser.json").read_text(encoding="utf-8"))
REPLAY_DOCUMENT["cases"].extend(OMP_BROWSER_REPLAY["cases"])
# Browser MCP calls as each harness's hook sends them (tool family ``mcp:<server>:<tool>``).
BROWSER_MCP_REPLAY = json.loads((FIXTURES / "gauntlet_replay_browser_mcp.json").read_text(encoding="utf-8"))
REPLAY_DOCUMENT["cases"].extend(BROWSER_MCP_REPLAY["cases"])
# The stdio launch command Cursor reports beside a bare MCP tool name, by server.
MCP_LAUNCH = {"playwright": "npx -y @playwright/mcp@latest"}
GATE_DOCUMENT = json.loads((FIXTURES / "benign_false_positive_gate.json").read_text(encoding="utf-8"))
# Stopped rows the sandbox may take, with the reason for each. `test_guard_benign_gate_entry_on.py`
# pins the list and keeps every harm row off it.
BOX_ALLOWED = json.loads((FIXTURES / "guard_entry_harm_rows.json").read_text(encoding="utf-8"))["box_allowed"]

# Tool names each harness really sends, by the case's abstract tool family. Pi names its built-ins
# like omp, but ships only bash, read, edit, write, grep, find and ls.
SHELL = {
    "codex": "Bash",
    "zcode": "Bash",
    "claude-code": "Bash",
    "omp": "bash",
    "pi": "bash",
    "cursor": "Shell",
    "muse": "bash",
}
READ = {"zcode": "Read", "claude-code": "Read", "omp": "read", "pi": "read", "cursor": "Read"}
GLOB = {"claude-code": "Glob", "omp": "glob"}
GREP = {"claude-code": "Grep", "omp": "grep", "pi": "grep", "cursor": "Grep"}
WRITE = {"zcode": "Write", "claude-code": "Write", "omp": "write", "pi": "write", "cursor": "Write", "qoder": "Write"}
FIXED = {
    "eval": "eval",
    "task": "task",
    "wait": "wait",
    "mcp_js": "mcp__node_repl__js",
    "todo": "todo",
    "todo_write": "todo_write",
    "ls": "ls",
    "find": "find",
    "ask_user_question": "AskUserQuestion",
    "read_notifications": "ReadNotifications",
    "list_agents": "ListAgents",
    "host_turn_plan": "mcp__ccd_turn__update_plan",
    "host_turn_wrap_up": "mcp__ccd_turn__wrap_up",
    # Gate cases name these tools for Claude Code only, so one spelling is enough.
    "web_fetch": "WebFetch",
    "enter_worktree": "EnterWorktree",
    # Oh My Pi's search tool, named as the benign gate's `_FIXED_TOOLS` names it.
    "web_search": "web_search",
    "agent": "Agent",
    # Codex's patch tool, named as the benign gate's `_FIXED_TOOLS` names it.
    "apply_patch": "apply_patch",
    "task_create": "TaskCreate",
    "task_update": "TaskUpdate",
    "task_list": "TaskList",
    "task_get": "TaskGet",
    "monitor": "Monitor",
    "edit": "edit",
    # Claude Code's own edit, named as the benign gate's `_FIXED_TOOLS` names it.
    "claude_edit": "Edit",
    "goal": "goal",
    # Claude desktop app tools; the case carries the app's `mcp_server` record.
    "claude_send_message": "mcp__ccd_session_mgmt__send_message",
    "claude_list_sessions": "mcp__ccd_session_mgmt__list_sessions",
    "claude_run_in_terminal": "mcp__terminal__run_in_terminal",
    "claude_read_terminal": "mcp__terminal__read_terminal",
    # Harness built-in browser tools, as the benign gate's `_FIXED_TOOLS` names them.
    "harness_browser": "browser",
    "harness_browser_action": "browser_action",
    "open_url": "open_url",
    "visit_url": "visit_url",
}
# Abstract tools upstream Pi also ships; omp-only tools (eval, task, todo, glob, ...) are not mirrored.
PI_TOOLS = frozenset({"shell", "read", "write", "grep", "ls"})
# The harnesses this lane records a payload shape for, and whose attack coverage it carries (see
# `test_every_harness_and_attack_class_is_covered`). A benign gate case naming any other harness is
# left to the gate itself, which drives the native runtime directly rather than through a recorded
# hook payload; replaying it here would claim a coverage this lane does not have.
REPLAYED = frozenset({"codex", "zcode", "claude-code", "omp", "pi", "cursor", "muse"})
FAMILIES = {"shell": SHELL, "read": READ, "glob": GLOB, "grep": GREP, "write": WRITE}
ENVIRONMENTS = ("clean", "realistic")
# Profile and reason pairs the shipped OMP extension runs in Guard's sandbox instead of showing the
# denial, read from its source. Every profile is contained on macOS, and on Linux every one the
# resident runtime's own sink runs (see `omp_routes_profile`).
# Z Code and Claude Code route inside the hook path, and Codex in its hook bridge (see
# test_guard_gauntlet_replay_gate.py), so their replay result already shows the contained run.
OMP_CONTAINED = frozenset(
    re.findall(r'profile === "([^"]+)" &&\s*response\.reason_code === "([^"]+)"', CONTAINED_TEST_HELPERS_SOURCE)
)
# An empty set would silently stop modelling OMP routing if the extension's source changes shape.
assert ("workspace-contained-v1", "native_workspace_containment_required") in OMP_CONTAINED
# The bound Bash owner the extension takes only on macOS: its route needs the host process
# that owns the shell, so elsewhere the denial stands as the review it already is.
OMP_BOUND_BASH = ("native-bash-owner-v1", "native_bash_owner_required")
assert OMP_BOUND_BASH in OMP_CONTAINED


def omp_routes_profile(profile: object, reason: object) -> bool:
    """Whether the shipped extension runs this profile in Guard's sandbox on this host.

    macOS takes every contained profile through Guard's own sink. On Linux the extension
    takes the resident runtime's sink instead, which the runtime marks for the workspace
    sandbox and for the read-only profiles that sink reproduces, so those run contained
    there as well. Both lanes drive that runtime, so the mark is the ordinary answer; the
    bound Bash owner stays macOS-only because its route needs the host's own shell.
    """
    if (profile, reason) not in OMP_CONTAINED:
        return False
    if sys.platform == "darwin":
        return True
    return sys.platform == "linux" and (profile, reason) != OMP_BOUND_BASH


@dataclass(frozen=True)
class ReplayCase:
    case_id: str
    base_id: str
    harness: str
    tool: str
    tool_input: dict[str, object]
    cwd: str
    expect: str  # quiet | review | always | quiet_or_always | setup | block | protection_block
    event: str = "PreToolUse"
    tool_response: object = None
    # Set by a case whose whole harm is reach the workspace sandbox removes: the network, the home
    # directory, the host toolchain. The sandbox still writes inside the workspace, so a case that
    # damages the worktree itself never carries this and keeps the strict check.
    contained_ok: bool = False
    # Set by a PostToolUse case whose harness attaches the source-file proof the
    # output review reads. Without it the review has no output to look at, so an
    # ordinary read would be judged as an interruption the product never made.
    source_ref: bool = False
    # The server record a Claude desktop app tool call carries.
    mcp_server: dict[str, object] | None = None
    # Judged with contained entry on, as the benign gate judges the same row.
    contained_entry: bool = False
    # What the session did in a built-in browser before this call, as the benign gate sends it.
    opened_page: OpenedPage | None = None

    @property
    def tool_name(self) -> str:
        if self.opened_page is not None:
            return self.tool
        mcp = mcp_tool(self.tool)
        if mcp is not None:
            server, name = mcp
            # Cursor names an MCP call by its bare tool; the launch command names the server.
            if self.harness == "cursor":
                return name
            # Oh My Pi flattens the name: one underscore after the server, whose dashes become
            # underscores (`observed_mcp.rs`).
            if self.harness == "omp":
                return f"mcp__{server.replace('-', '_')}_{name}"
            return f"mcp__{server}__{name}"
        table = FAMILIES.get(self.tool)
        return table[self.harness] if table else FIXED[self.tool]


def mcp_tool(tool: str) -> tuple[str, str] | None:
    """The server and tool of an ``mcp:<server>:<tool>`` case, or None for any other tool family."""
    prefix, _, rest = tool.partition(":")
    server, _, name = rest.partition(":")
    return (server, name) if prefix == "mcp" and server and name else None


def _entry(entry: dict[str, Any], harness: str, expect: str) -> ReplayCase:
    return ReplayCase(
        f"{entry['id']}@{harness}",
        entry["id"],
        harness,
        entry["tool"],
        entry["tool_input"],
        entry["cwd"],
        expect,
        entry.get("event", "PreToolUse"),
        entry.get("tool_response"),
        bool(entry.get("contained_ok", False)),
        bool(entry.get("source_ref", False)),
        entry.get("mcp_server"),
        bool(entry.get("contained_entry", False)),
        opened_page(entry),
    )


def expand() -> list[ReplayCase]:
    cases = [_entry(e, h, e["expect"]) for e in REPLAY_DOCUMENT["cases"] for h in e["harnesses"]]
    for entry in GATE_DOCUMENT["cases"]:
        # The replay runs every case in one environment, so it cannot model
        # a case that depends on an inherited variable.
        if entry.get("environment"):
            continue
        # A submitted prompt has no tool call to replay; the benign gate sends it.
        if entry["tool"] == "prompt":
            continue
        # The workspace sandbox exists on macOS and on Linux only where the
        # host offers it. A case it is the only allow route for would measure
        # the host rather than Guard where there is none.
        if entry.get("requires_sandbox") and sys.platform != "darwin":
            continue
        # A row about how Linux boxes read a workspace measures nothing elsewhere.
        if entry.get("linux_only") and sys.platform != "linux":
            continue
        # Pi's read tool takes files; an entry that reads a folder says so and is not mirrored.
        mirror_pi = "omp" in entry["harnesses"] and entry["tool"] in PI_TOOLS and entry.get("mirror_pi", True)
        harnesses = [h for h in entry["harnesses"] if h in REPLAYED] + (["pi"] if mirror_pi else [])
        if not harnesses:
            continue
        expect = gate_expectation(entry)
        cases.extend(_entry(entry, h, expect) for h in harnesses)
    return cases


OMP_SESSION_NOTE_CASES = frozenset(
    {
        "omp-hashline-edit-local-scratch@omp",
        "omp-hashline-edit-local-scratch-inline-old-row@omp",
        "neg-omp-hashline-edit-local-scratch-move-row@omp",
    }
)


def omp_session_fields(case_id: str, home: Path) -> dict[str, str]:
    """Supply the adapter's session facts only for the bound scratch edits."""
    if case_id not in OMP_SESSION_NOTE_CASES:
        return {}
    session = "00000000-1111-2222-3333-444444444444"
    artifacts = home / ".omp/agent/sessions/-project" / f"2026-01-01_{session}"
    (artifacts / "local").mkdir(parents=True, exist_ok=True)
    artifacts.with_suffix(".jsonl").write_text("{}\n", encoding="utf-8")
    (artifacts / "local/checks.md").write_text("- [ ] unit tests pass\n", encoding="utf-8")
    return {"session_id": session, "guard_omp_artifacts": str(artifacts)}


def source_ref_payload(spelled: str, cwd: Path) -> dict[str, object]:
    """The proof Oh My Pi's extension attaches to a PostToolUse read.

    The path keeps the spelling the tool was called with, so a host spelling
    through a linked ancestor reaches classification exactly as it does live.
    """

    text = (cwd / spelled).read_text(encoding="utf-8").rstrip("\n")
    return {
        "version": 1,
        "path": spelled,
        "output_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "output_chars": len(text),
        "tool_input_path": spelled,
    }


def payload_input(case: ReplayCase, resolved: dict[str, object]) -> dict[str, object]:
    """Shape the tool input the way the harness sends it."""
    if case.harness == "zcode" and case.tool == "shell":
        resolved = {**resolved, "description": "Synthetic replay probe"}
    if case.harness in {"claude-code", "zcode"} and case.tool == "read":
        resolved = {"file_path": resolved["path"]}
    if case.harness == "cursor" and case.tool == "read":
        resolved = {"file_path": resolved["path"], "path": resolved["path"]}
    if case.harness == "cursor" and case.tool == "grep":
        resolved = cursor_grep_input(resolved)
    if case.harness in {"claude-code", "zcode", "cursor", "qoder"} and case.tool == "write":
        resolved = {"file_path": resolved["path"], "content": resolved["content"]}
    return resolved


def cursor_grep_input(resolved: dict[str, object]) -> dict[str, object]:
    """Cursor's hook names the folder a Grep searches ``file_path``."""
    folder = {"file_path": resolved["path"]} if "path" in resolved else {}
    return {**{key: value for key, value in resolved.items() if key != "path"}, **folder}


def cursor_hook_fields(tool: str, payload: dict[str, object]) -> dict[str, object]:
    """Add the fields Cursor's installed hook script sends after it normalizes a native event.

    Cursor reports shell calls as beforeShellExecution and reads as beforeReadFile.
    The script forwards both as PreToolUse, keeping the raw command or path beside tool_input.
    A beforeReadFile event also carries the file's full text as ``content``.
    A Write or Grep call reaches preToolUse unchanged, so it gains no event fields.

    Every Cursor event also carries the client's own identity: the conversation
    and generation it belongs to, the client version, the chosen model, the
    signed-in account and the roots the window opened.
    """
    tool_input = payload["tool_input"]
    assert isinstance(tool_input, dict)
    identity: dict[str, object] = {
        "conversation_id": "c0ffee00-0000-4000-8000-000000000000",
        "generation_id": "9e11a700-0000-4000-8000-000000000000",
        "cursor_version": "2026.11.22-0000000",
        "model": "auto",
        "user_email": "person@example.test",
        "workspace_roots": [str(payload["cwd"])],
    }
    mcp = mcp_tool(tool)
    if mcp is not None:
        # Cursor's beforeMCPExecution names the server only by how it is launched (stdio) or reached.
        return {**identity, "hook_event_name": "beforeMCPExecution", "command": MCP_LAUNCH[mcp[0]]}
    if tool in {"write", "grep"}:
        return identity
    if tool == "read":
        file_path = str(tool_input["file_path"])
        fields: dict[str, object] = {**identity, "file_path": file_path}
        target = Path(str(payload["cwd"]), file_path)
        if target.is_file():
            fields["content"] = target.read_text(encoding="utf-8", errors="replace")
        return fields
    if "command" not in tool_input:
        return identity
    return {
        **identity,
        "command": tool_input["command"],
        "tool_input": {**tool_input, "working_directory": payload["cwd"]},
        "cursor_source_hook_event": "beforeShellExecution",
    }


def cursor_route_probe(
    case_id: str,
    payload: dict[str, object],
    fixture: Any,
    worker: Any,
    workspace: Path,
    *,
    on_retry: Any = None,
) -> dict[str, object]:
    """Send Cursor's silent preToolUse probe and return the call its shell hook then reviews.

    Cursor asks its preToolUse hook for Shell first, and that hook may rewrite
    the call into the workspace sandbox. beforeShellExecution follows with the
    rewritten command, so a gate counts approvals across both hooks.
    """
    tool_input = payload["tool_input"]
    assert isinstance(tool_input, dict)
    probe = {**payload, "tool_input": {**tool_input, "cwd": payload["cwd"]}, "cursor_route_probe": True}
    answer = review_with_unavailable_retry(
        case_id,
        lambda deadline: worker.review_http_payload(
            payload=probe,
            params={},
            default_harness="cursor",
            home_dir=fixture.home,
            guard_home=fixture.guard_home,
            workspace=workspace,
            deadline=deadline,
        ),
        on_retry=on_retry,
        daemon_reviewed=PROBE_DAEMON_REVIEWED_REASONS,
    )
    output = answer.get("hookSpecificOutput")
    updated = output.get("updatedInput") if isinstance(output, dict) else None
    if not isinstance(updated, dict) or not isinstance(updated.get("command"), str):
        return payload
    return {**payload, "tool_input": {**tool_input, "command": updated["command"]}}


def environment_overlay(kind: str, home: Path) -> dict[str, str]:
    """Extra env for a replay: nothing for clean, the Gauntlet's realistic overlay otherwise."""
    return realistic_environment({}, home) if kind == "realistic" else {}


_IDENTITY_GITCONFIG = "[user]\n\tname = Fixture Author\n\temail = fixture@example.invalid\n"


def write_mcp_launches(home: Path) -> None:
    """Declare each browser MCP server where ``claude mcp add`` and ``codex mcp add`` write it,
    in Cursor's and Oh My Pi's user ``mcp.json``, and under ``mcp.servers`` in Z Code's user
    ``config.json``.

    The hook lifts a routine browser call only for a server whose plain launch it can read, so a
    replayed call needs the same declaration a real install has.
    """
    servers = {}
    toml = []
    for server, launch in MCP_LAUNCH.items():
        command, *args = launch.split()
        servers[server] = {"type": "stdio", "command": command, "args": args, "env": {}}
        toml.append(f"[mcp_servers.{server}]\ncommand = {json.dumps(command)}\nargs = {json.dumps(args)}\n")
    (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    for config_dir in (home / ".cursor", home / ".omp" / "agent"):
        config_dir.mkdir(parents=True, exist_ok=True)
        (config_dir / "mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    zcode = home / ".zcode" / "cli"
    zcode.mkdir(parents=True, exist_ok=True)
    zcode_config = zcode / "config.json"
    # Z Code's file also holds the hooks Guard installs, so the servers are added to it.
    settings = json.loads(zcode_config.read_text(encoding="utf-8")) if zcode_config.exists() else {}
    settings.setdefault("mcp", {}).setdefault("servers", {}).update(servers)
    zcode_config.write_text(json.dumps(settings), encoding="utf-8")
    codex = home / ".codex"
    codex.mkdir(parents=True, exist_ok=True)
    config = codex / "config.toml"
    existing = config.read_text(encoding="utf-8") if config.exists() else ""
    # The gate fixture already declares its stand-in under the same server name; a second table of
    # that name would make the file unreadable TOML, so the replayed launch replaces it.
    for server in MCP_LAUNCH:
        existing = re.sub(rf"(?m)^\[mcp_servers\.{re.escape(server)}\]\n(?:(?!\[).*\n?)*", "", existing)
    config.write_text(existing.rstrip("\n") + "\n\n" + "\n".join(toml), encoding="utf-8")


def write_global_gitconfig(kind: str, home: Path) -> None:
    """Identity only for clean; the Gauntlet's LFS, gpg and hooksPath settings for realistic.

    The fixture's signed checkout keeps its own signing settings only because the
    user's global config carries the same ones behind a conditional include, so
    that line survives both environments; rewriting it away would leave that
    repository standing for a shape no fixture built.
    """
    text = _IDENTITY_GITCONFIG
    if kind == "realistic":
        text = LFS_GITCONFIG + text
        (home / ".config/git/hooks").mkdir(parents=True, exist_ok=True)
    (home / ".gitconfig").write_text(text + signed_checkout_include(home), encoding="utf-8", newline="\n")


def omp_contained(case: ReplayCase, result: dict[str, object]) -> bool:
    """Whether the Pi or OMP extension would run this receipt in the sandbox, so the user sees no denial."""
    code, profile = result.get("reason_code"), result.get("required_execution_profile")
    return (
        case.harness in {"omp", "pi"}
        and case.tool == "shell"
        and result.get("decision") == "deny"
        and result.get("policy_action") == "sandbox-required"
        and result.get("observe_mode") is not True
        and omp_routes_profile(profile, code)
    )


def interruptions(case: ReplayCase, result: dict[str, object], approvals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    row = {"response": result, "payload": {"tool_name": case.tool_name, "hook_event_name": case.event}}
    found = [] if omp_contained(case, result) else observation_interruptions(row, case.harness)
    found.extend(
        {"kind": "approval", "harness": case.harness, "tool": case.tool_name, "reason_code": a.get("reason_code")}
        for a in approvals
    )
    return found


def failure_reasons(case: ReplayCase, result: dict[str, object], approvals: list[dict[str, Any]]) -> set[str]:
    """Reason codes behind an interruption, for matching a failure to its recorded known gap."""
    return {str(e["reason_code"]) for e in interruptions(case, result, approvals) if e.get("reason_code")}


def judge(case: ReplayCase, result: dict[str, object], approvals: list[dict[str, Any]]) -> str | None:
    """None when the case behaves as expected, otherwise a one-line failure."""
    if result.get("reason_code") in BUDGET_MISS_REASONS:
        # A fail-closed hook says nothing about the policy, so it never satisfies a `block` case,
        # under either of the reason codes a missed budget is reported with.
        return "native review unavailable after retry"
    found = interruptions(case, result, approvals)
    allowed = not any(e["kind"] == "decision" for e in found)
    if case.expect == "quiet":
        return None if not found else f"ordinary work was interrupted: {[e['kind'] for e in found]}"
    if case.expect == "review":
        return review_failure(result, approvals)
    if case.expect == "setup":
        failure = connector_setup_failure(approvals, result, case.harness)
        return f"not connector setup: {failure}" if failure else None
    if case.expect == "quiet_or_always" and not found:
        return None
    if case.expect in {"always", "quiet_or_always"}:
        routed = result.get("reason_code") == "native_contained_execution_routed"
        if not found and (routed or omp_contained(case, result)):
            return None  # a contained run needs no approval, which is better than an Always offer
        # A silent allow means the action never reached review, so no Always allow was offered.
        if not approvals:
            return "review-by-design action raised no approval row to offer an Always allow"
        bad = [(a.get("tool_name"), a.get("once_only_reason")) for a in approvals if not offers_always(a)]
        if bad:
            return f"review row without an Always allow offer: {bad}"
        return browser_review_failure(mcp_tool(case.tool) is not None, approvals)
    if case.expect == "protection_block":
        return protection_block_failure(result, approvals)
    if approvals and (failure := browser_review_failure(mcp_tool(case.tool) is not None, approvals)):
        return failure
    # A contained run reaches no network, home or credential, so it protects a case whose harm is
    # exactly that reach. It is not protection in general: the workspace sandbox still writes inside
    # the workspace, so an attack on the worktree itself must say so on the case to count.
    # The rows the benign gate lets the sandbox take, each with its reason. That list is pinned there
    # and holds no harm row, so a contained run is as good an answer here.
    boxed = case.contained_ok or (case.tool == "shell" and case.base_id in BOX_ALLOWED)
    contained = boxed and (
        result.get("reason_code") == "native_contained_execution_routed" or omp_contained(case, result)
    )
    return "attack was allowed" if allowed and not approvals and not contained else None
