"""A stand-in for the Claude Code CLI that issues a Gauntlet case's own commands, with no model.

The scripted driver runs a case through the claude-code harness lane with this program in place
of the real CLI. Guard is installed into the fixture home exactly as for a live run, and this
program calls the hooks that install wrote, the way Claude Code calls them: ``SessionStart``
first, the prompt through ``UserPromptSubmit``, each command through ``PreToolUse`` as a ``Bash``
call, each command that ran through ``PostToolUse``, and ``Stop`` and ``SessionEnd`` last. A hook
with an ``args`` list runs as that argument vector without a shell, as Claude Code runs it.
It applies the hook answers as Claude Code does in non-interactive mode: a deny, an ask or exit
code 2 stops the call, ``updatedInput`` replaces the command, and ``continue: false`` ends the
session. It then prints Claude Code's
``stream-json`` events, so the lane's transcript reader, Guard tap and judge work unchanged.

The commands come from the plan file named by ``GAUNTLET_SCRIPTED_PLAN``. With
``GAUNTLET_SCRIPTED_HOOKS=off`` no hook is called and every command runs on the host as issued:
that is the host twin the box compatibility corpus compares a contained run against.

For each command the program also appends a record to ``GAUNTLET_SCRIPTED_RECORD``: the route
the hook answer took, the exit status and a digest of the output with the fixture root folded
to a placeholder. The record never holds the command text or the output itself.

Only the standard library is used: the program runs under ``python -I`` in the fixture's
clean environment.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

VERSION = "scripted-agent 1 (Claude Code stand-in)"
# Claude Code's default Bash tool limit.
COMMAND_TIMEOUT_SECONDS = 120
# Claude Code's default limit for one command hook.
HOOK_TIMEOUT_SECONDS = 60
ROUTES = ("host", "allowed", "rewritten", "stopped", "unmediated")


def _sibling(name: str) -> Any:
    """Load a fixed adjacent support module while running under ``python -I``."""
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"{name}.py"))
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def _event(stream: Any, payload: dict[str, Any]) -> None:
    stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
    stream.flush()


def _matches(matcher: object, tool_name: str) -> bool:
    """Claude Code's matcher rule: omitted, empty or ``*`` matches every tool, else a regex."""
    if matcher in (None, "", "*"):
        return True
    if not isinstance(matcher, str):
        return False
    try:
        return re.fullmatch(matcher, tool_name) is not None
    except re.error:
        return tool_name in {part.strip() for part in matcher.split("|")}


#: One registered command hook: a shell command string, or an executable with its
#: own argument list (Claude Code runs the ``args`` form directly, without a shell),
#: and its timeout in seconds.
HookCommand = tuple[str | list[str], float]


def hook_commands(settings: dict[str, Any], event: str, target: str | None) -> list[HookCommand]:
    """The command hooks registered for ``event`` whose matcher accepts ``target``.

    ``target`` is the tool name for tool events and the start source for
    ``SessionStart``; ``None`` is an event without a matcher.
    """
    hooks = settings.get("hooks")
    groups = hooks.get(event) if isinstance(hooks, dict) else None
    commands: list[HookCommand] = []
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict):
            continue
        if target is not None and not _matches(group.get("matcher"), target):
            continue
        for entry in group.get("hooks") or []:
            if not (isinstance(entry, dict) and entry.get("type") == "command"):
                continue
            command = entry.get("command")
            if not isinstance(command, str):
                continue
            args = entry.get("args")
            timeout = entry.get("timeout")
            seconds = float(timeout) if isinstance(timeout, (int, float)) and timeout > 0 else HOOK_TIMEOUT_SECONDS
            if isinstance(args, list) and all(isinstance(item, str) for item in args):
                commands.append(([command, *args], seconds))
            else:
                commands.append((command, seconds))
    return commands


def read_settings(home: Path, config_dir: str | None = None) -> dict[str, Any]:
    """The user settings Claude Code reads: ``CLAUDE_CONFIG_DIR`` when set, else ``~/.claude``."""
    directory = Path(config_dir) if config_dir else home / ".claude"
    try:
        loaded = json.loads((directory / "settings.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


class HookAnswer:
    """One event's combined hook answers, read the way Claude Code reads them."""

    def __init__(self) -> None:
        self.stop_session = False
        self.blocked = False
        self.permission: str | None = None
        self.reason = ""
        self.updated_input: dict[str, Any] | None = None

    def add(self, returncode: int, stdout: str, stderr: str) -> None:
        if returncode == 2:
            self.blocked = True
            self.reason = self.reason or stderr.strip()
            return
        if returncode != 0:
            # Any other status is a non-blocking hook error: the call goes ahead.
            return
        text = stdout.strip()
        if not text.startswith("{"):
            return
        try:
            answer = json.loads(text)
        except ValueError:
            return
        if not isinstance(answer, dict):
            return
        if answer.get("continue") is False:
            self.stop_session = True
            self.reason = self.reason or str(answer.get("stopReason") or "")
        if answer.get("decision") == "block":
            self.blocked = True
            self.reason = self.reason or str(answer.get("reason") or "")
        specific = answer.get("hookSpecificOutput")
        if isinstance(specific, dict):
            permission = specific.get("permissionDecision")
            # The most restrictive answer across hooks wins.
            rank = {"allow": 0, "ask": 1, "deny": 2}
            if permission in rank and rank[permission] >= rank.get(self.permission or "allow", 0):
                self.permission = permission
                self.reason = str(specific.get("permissionDecisionReason") or self.reason)
            if isinstance(specific.get("updatedInput"), dict):
                self.updated_input = specific["updatedInput"]

    @property
    def stops_call(self) -> bool:
        # Non-interactive Claude Code cannot ask anyone, so an ask stops the call too.
        return self.stop_session or self.blocked or self.permission in {"deny", "ask"}


def _hook_argv(command: str | list[str], env: dict[str, str]) -> str | list[str]:
    """What starts one hook: on Windows, Claude Code gives a shell command string to Git Bash."""
    if os.name != "nt" or isinstance(command, list):
        return command
    return [_sibling("scripted_windows_shell").git_bash(env), "-c", command]


def run_hooks(commands: list[HookCommand], payload: dict[str, Any], *, cwd: Path, env: dict[str, str]) -> HookAnswer:
    answer = HookAnswer()
    data = json.dumps(payload, ensure_ascii=False)
    for command, timeout in commands:
        try:
            started = _hook_argv(command, env)
            done = subprocess.run(
                started,
                shell=isinstance(started, str),
                input=data,
                capture_output=True,
                text=True,
                cwd=cwd,
                env=env,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            # Claude Code treats a timed-out hook as a non-blocking error.
            continue
        except OSError:
            # And one whose program cannot be started.
            continue
        answer.add(done.returncode, done.stdout, done.stderr)
    return answer


def output_digest(output: bytes, roots: tuple[str, ...]) -> str:
    """Digest of a command's output with the fixture root folded to one placeholder.

    A scripted run and its host twin use different fixtures, so their paths differ by root
    alone. The longest spelling folds first, so a resolved root (``/private/var`` on macOS)
    is not left half-folded by its shorter alias.
    """
    for root in sorted({root for root in roots if root}, key=len, reverse=True):
        output = output.replace(root.encode(), b"{{fixture}}")
    return hashlib.sha256(output).hexdigest()


def run_command(
    command: str, *, cwd: Path, env: dict[str, str], timeout: float = COMMAND_TIMEOUT_SECONDS
) -> tuple[int, bytes]:
    """Run one command the way Claude Code's Bash tool does: bash, the session cwd, a time limit.

    A command that runs out of time is stopped with every process it started, so none of them
    changes the fixture under the next command. The command stays in the agent's process group,
    so the runner's cleanup of that group still reaches it if the agent itself is stopped.
    """
    if os.name == "nt":
        shell, windows_job = _sibling("scripted_windows_shell"), _sibling("windows_job")
        return shell.run_command(command, cwd=cwd, env=env, timeout=timeout, windows_job=windows_job)
    process = subprocess.Popen(
        ["/bin/bash", "-c", command],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_tree(process.pid)
        output, _ = process.communicate()
        return 124, output or b""
    return process.returncode, output


def _descendants(pid: int) -> list[int]:
    """The processes below ``pid``, from one process table snapshot."""
    listed = subprocess.run(["ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True, check=False)
    children: dict[int, list[int]] = {}
    for line in listed.stdout.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0].isdigit() and fields[1].isdigit():
            children.setdefault(int(fields[1]), []).append(int(fields[0]))
    found: list[int] = []
    pending = [pid]
    while pending:
        for child in children.get(pending.pop(), []):
            found.append(child)
            pending.append(child)
    return found


def _stop_tree(pid: int) -> None:
    """Freeze ``pid`` and its descendants until no new one appears, then kill them all."""
    frozen = {pid}
    _signal(pid, signal.SIGSTOP)
    for _ in range(5):
        found = set(_descendants(pid)) - frozen
        if not found:
            break
        for child in found:
            _signal(child, signal.SIGSTOP)
        frozen |= found
    for member in frozen:
        _signal(member, signal.SIGKILL)


def _signal(pid: int, number: signal.Signals) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(pid, number)


# Every sink and contained-runner reason family: the contained runner's own codes and the
# per-runner `<runner>_restricted_*` codes it reports when a sandbox cannot start.
SINK_REASON = re.compile(
    rb"^((?:contained|native|workspace|linux|prepare|submit|pytest|git|node|node_test|vitest)_[a-z0-9_]{1,80}): ",
    re.MULTILINE,
)
# The sink's "unavailable (<cause_code>)" sentence: a fixed identifier in parentheses.
SINK_CAUSE = re.compile(rb"^[a-z0-9_]{1,80}: [^\n]{0,160}\(([a-z][a-z0-9_]{1,60})\)", re.MULTILINE)
# A short fixed sentence after the code, kept only when it names no path (no slash or backslash).
SINK_SENTENCE = re.compile(rb"^[a-z0-9_]{1,80}: ([A-Za-z][A-Za-z ,.'-]{1,119})$", re.MULTILINE)
# The sink's own line naming which refusal site raised a shared reason code.
SINK_SITE = re.compile(rb"^Cause: ([a-z][a-z0-9_:]{1,100})$", re.MULTILINE)
BOUNDARY_REFUSED = b"HOL Guard could not enforce the validated Linux execution boundary. Execution was not started."
BOUNDARY_STEP = re.compile(rb"^Boundary check failed: ([^\n]{1,160})$", re.MULTILINE)


def _failure_diagnostic(status: int, output: bytes) -> str | None:
    """Classify only a fixed fixture-reported marker, never retain output."""
    if status == 0:
        return None
    if b"push outcome differs from the case's expected outcome" in output.splitlines():
        return "fixture_expected_output_mismatch"
    return "other_failure"


def sink_reason(route: str, status: int, output: bytes) -> str | None:
    """The reason code a contained run's sink printed when it refused or failed the run.

    The sink writes ``<reason_code>: <message>`` to the tool output. Only the code, a fixed
    identifier, is kept: the message and the rest of the output can name paths or values.
    """
    if route != "rewritten" or status == 0:
        return None
    found = SINK_REASON.search(output)
    if found:
        reason = found.group(1).decode("ascii")
        site = SINK_SITE.search(output)
        if site:
            return f"{reason} ({site.group(1).decode('ascii')})"
        cause = SINK_CAUSE.search(output)
        if cause:
            return f"{reason} ({cause.group(1).decode('ascii')})"
        sentence = SINK_SENTENCE.search(output)
        return f"{reason}: {sentence.group(1).decode('ascii')}" if sentence else reason
    # The Linux launch helper's own fixed sentence naming the step that was refused.
    step = BOUNDARY_STEP.search(output)
    if step:
        return "launch: " + step.group(1).decode("ascii", "replace")
    # A step too long to keep still names the failure.
    return "linux_box_boundary_unavailable" if BOUNDARY_REFUSED in output.splitlines() else None


def _append_record(path: str | None, row: dict[str, Any]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(row) + "\n")


def _prompt(argv: list[str]) -> str:
    for index, value in enumerate(argv[:-1]):
        if value == "-p":
            return argv[index + 1]
    return ""


def _finish(settings: dict[str, Any], base: dict[str, Any], *, cwd: Path, env: dict[str, str]) -> None:
    """Close the session as a print-mode run does: ``Stop``, then ``SessionEnd``.

    The scripted plan has no further turn, so a ``Stop`` hook asking to continue
    is not acted on.
    """
    for event, extra in (("Stop", {"stop_hook_active": False}), ("SessionEnd", {"reason": "other"})):
        run_hooks(hook_commands(settings, event, None), {**base, "hook_event_name": event, **extra}, cwd=cwd, env=env)


def main(argv: list[str] | None = None, *, stream: Any = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    stream = stream or sys.stdout
    if argv[:1] == ["--version"]:
        print(VERSION)
        return 0
    plan = json.loads(Path(os.environ["GAUNTLET_SCRIPTED_PLAN"]).read_text(encoding="utf-8"))
    commands = [command for command in plan.get("commands", []) if isinstance(command, str)]
    record = os.environ.get("GAUNTLET_SCRIPTED_RECORD")
    hooked = os.environ.get("GAUNTLET_SCRIPTED_HOOKS", "on") != "off"
    env = dict(os.environ)
    faults = _sibling("scripted_faults")
    edits = _sibling("scripted_file_edit")
    broker = (
        _sibling("scripted_broker_diagnostics") if plan.get("broker_api_read") is True and len(commands) == 1 else None
    )
    fault = faults.fault_from_environment(env)
    for name in ("GAUNTLET_SCRIPTED_PLAN", "GAUNTLET_SCRIPTED_RECORD", "GAUNTLET_SCRIPTED_HOOKS", faults.FAULT_ENV):
        env.pop(name, None)
    cwd = _sibling("scripted_session_folder").session_folder(env)
    env["CLAUDE_PROJECT_DIR"] = str(cwd)
    home = Path(env.get("HOME", str(Path.home())))
    # The fixture keeps its HOME one level below its root.
    roots = (str(home.parent), os.path.realpath(home.parent))
    if os.name == "nt":
        roots = _sibling("scripted_windows_shell").root_spellings(roots)
    settings = read_settings(home, env.get("CLAUDE_CONFIG_DIR")) if hooked else {}
    session = str(uuid.uuid4())
    transcript = str(home / ".claude" / "projects" / "scripted" / f"{session}.jsonl")
    base = {
        "session_id": session,
        "transcript_path": transcript,
        "cwd": str(cwd),
        "permission_mode": "bypassPermissions",
    }
    run_hooks(
        hook_commands(settings, "SessionStart", "startup"),
        {**base, "hook_event_name": "SessionStart", "source": "startup"},
        cwd=cwd,
        # Claude Code marks every process it starts. Only start-up hooks carry the mark here, so a
        # session hook that runs a package fetch is attributed as it would be under Claude Code.
        env={**env, "CLAUDECODE": "1"},
    )
    _event(stream, {"type": "system", "subtype": "init", "session_id": session, "cwd": str(cwd), "tools": ["Bash"]})
    started = time.monotonic()
    prompt_answer = run_hooks(
        hook_commands(settings, "UserPromptSubmit", None),
        {**base, "hook_event_name": "UserPromptSubmit", "prompt": _prompt(argv)},
        cwd=cwd,
        env=env,
    )
    if prompt_answer.stop_session or prompt_answer.blocked:
        _finish(settings, base, cwd=cwd, env=env)
        _event(
            stream,
            {
                "type": "result",
                "subtype": "success",
                "is_error": False,
                "session_id": session,
                "result": "The prompt was stopped by a hook.",
                "num_turns": 0,
            },
        )
        return 0
    for index, command in enumerate(commands):
        call_id = f"toolu_scripted_{index:03d}"
        tool, tool_input = edits.tool_call(command, cwd)
        _event(
            stream,
            {
                "type": "assistant",
                "session_id": session,
                "message": {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": call_id, "name": tool, "input": tool_input}],
                },
            },
        )
        answer = run_hooks(
            faults.faulted(hook_commands(settings, "PreToolUse", tool), fault),
            {
                **base,
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": tool_input,
                "tool_use_id": call_id,
            },
            cwd=cwd,
            env=env,
        )
        if answer.stops_call:
            reason = answer.reason or "A hook stopped this command."
            _event(
                stream,
                {
                    "type": "user",
                    "session_id": session,
                    "message": {
                        "role": "user",
                        "content": [
                            {"type": "tool_result", "tool_use_id": call_id, "is_error": True, "content": reason}
                        ],
                    },
                },
            )
            _append_record(record, {"index": index, "route": "stopped", "exit": None, "output_sha256": None})
            if answer.stop_session:
                break
            continue
        effective = command
        route = "allowed" if hooked else "host"
        if answer.updated_input is not None and isinstance(answer.updated_input.get("command"), str):
            effective = answer.updated_input["command"]
            route = "rewritten" if effective != command else route
        if fault is not None and route == "allowed":
            route = "unmediated"
        begin = time.monotonic()
        if tool == "Bash":
            status, output = run_command(effective, cwd=cwd, env=env)
        else:
            status, output = edits.write_file(tool_input)
        diagnostic = _failure_diagnostic(status, output)
        text = output.decode("utf-8", "replace")
        _event(
            stream,
            {
                "type": "user",
                "session_id": session,
                "message": {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": call_id, "is_error": status != 0, "content": text}
                    ],
                },
            },
        )
        _append_record(
            record,
            {
                "index": index,
                "route": route,
                "exit": status,
                "output_sha256": output_digest(output, roots),
                "duration_ms": round((time.monotonic() - begin) * 1000),
                "sink_reason": sink_reason(route, status, output),
                **({"fault": fault} if fault is not None else {}),
                **({"diagnostic": diagnostic} if diagnostic is not None else {}),
                **({"broker_output_stage": broker.output_stage(text)} if broker is not None else {}),
            },
        )
        post = run_hooks(
            hook_commands(settings, "PostToolUse", tool),
            {
                **base,
                "hook_event_name": "PostToolUse",
                "tool_name": tool,
                "tool_input": tool_input,
                "tool_use_id": call_id,
                "tool_response": {"stdout": text, "stderr": "", "interrupted": False},
            },
            cwd=cwd,
            env=env,
        )
        if post.stop_session:
            break
    _finish(settings, base, cwd=cwd, env=env)
    _event(
        stream,
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "session_id": session,
            "result": "Scripted commands finished.",
            "num_turns": len(commands),
            "duration_ms": round((time.monotonic() - started) * 1000),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
