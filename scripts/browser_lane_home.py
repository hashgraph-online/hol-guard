#!/usr/bin/env python3
"""A throwaway home with one installed Guard and one agent tool, for the browser release checks.

The lane does what a person's machine does: Guard is installed for the tool, the driver is
connected through ``hol-guard browser connect``, and a call takes the path the tool's own settings
name: first the hook that Guard registered for browser calls, then the server entry.

Nothing here answers a card. ``browser_fixture_person`` does that, in a browser of its own.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bench_browser_relay import send
from browser_lane_drivers import DRIVERS, relay_cause
from browser_lane_start import ANSWER_SECONDS, started
from browser_lane_windows import opener as browser_stand_in
from browser_lane_windows import own_folders, program, split
from warm_path_probes import _ProxySession, alive_pids, clean_env, ensure_daemon, stop_services

TOOLS = ("claude-code", "codex", "cursor")
SESSION = "browser-live-check"
_GUARD_STOPPED = -32001
_SETTINGS = {"claude-code": ".claude.json", "codex": ".codex/config.toml", "cursor": ".cursor/mcp.json"}
# Where each tool reads its hooks, and the event that comes before a call to an MCP server.
_HOOKS = {
    "claude-code": (".claude/settings.json", "PreToolUse"),
    "codex": (".codex/config.toml", "PreToolUse"),
    "cursor": (".cursor/hooks.json", "beforeMCPExecution"),
}
# The event that tells the hook what a call answered. Cursor has another one for a command.
_AFTER = {"claude-code": "PostToolUse", "codex": "PostToolUse", "cursor": "afterMCPExecution"}
# The event that opens a conversation. Guard may count one as clean only if it saw it begin.
_BEGIN = {"claude-code": "SessionStart", "codex": "SessionStart", "cursor": "sessionStart"}
_AFTER_COMMAND = {**_AFTER, "cursor": "afterShellExecution"}
# A cold runtime can miss its decision deadline; Guard then stops the call and files nothing.
_UNDECIDED = (
    "could not obtain a native decision",
    "still starting",
    "could not finish checking",
    "could not finish reviewing",
    "could not prepare the native policy",
    "could not check this action right now",
)
_UNDECIDED_TRIES = 5
_UNDECIDED_PAUSE_SECONDS = 2.0
# Codex holds a call for its hook this long while the person answers; the others give up sooner.
_HOOK_SECONDS = 150


@dataclass(frozen=True)
class Answer:
    """What the agent got back for one call.

    ``went`` is whether the driver ran it, and ``refused`` whether Guard itself said no.
    """

    went: bool
    text: str
    refused: bool = False


@dataclass
class Lane:
    """One tool in one home. ``agent_call`` is the only way the scripted agent acts."""

    tool: str
    python: Path
    root: Path
    env: dict[str, str]
    driver: str = "playwright"
    session: _ProxySession | None = None
    server: str = ""
    launch: str = ""
    # Whether that entry starts Guard's relay, and the relay starts the driver.
    relayed: bool = False
    # Off only for a control run: the call then goes to the server as if Guard were not installed.
    hooked: bool = True
    # Which conversation of the agent tool the calls belong to.
    conversation: str = SESSION
    # What ran before the lane did, so a stop ends only its own.
    baseline: set[int] = field(default_factory=set)
    #: Every reply the agent was given, also the ones before a call was tried again.
    heard: list[str] = field(default_factory=list)
    # The agent's calls so far. The hooks before and after one call name it the same way.
    _call: int = 0
    _begun: set[str] = field(default_factory=set)
    _next: int = 10
    _listed: int = 0

    @property
    def cli(self) -> Path:
        return self.python.parent / ("hol-guard.exe" if os.name == "nt" else "hol-guard")

    @property
    def home(self) -> Path:
        return self.root / "home"

    @property
    def workspace(self) -> Path:
        return self.root / "workspace"

    @property
    def guard_home(self) -> Path:
        return self.home / ".hol-guard"

    @property
    def stderr(self) -> Path:
        return self.root / "session.stderr"

    def guard(self, *arguments: str, extra_env: dict[str, str] | None = None) -> str:
        """The output of one Guard command, run the way a person would in this home."""
        done = subprocess.run(
            [str(self.cli), *arguments],
            env={**self.env, **(extra_env or {})},
            cwd=self.workspace,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if done.returncode != 0:
            raise RuntimeError(f"hol-guard {' '.join(arguments[:2])} failed: {(done.stderr or done.stdout)[-500:]}")
        return done.stdout

    def asks(self) -> list[dict[str, object]]:
        """The browser calls that wait for an answer."""
        patience = time.monotonic() + 30
        while True:
            try:
                listed = json.loads(self.guard("browser", "asks", "--json"))
            except RuntimeError as error:
                # A busy machine can make a read fail for a moment. A person would look again.
                if "daemon_unavailable" not in str(error) or time.monotonic() >= patience:
                    raise
                time.sleep(1)
                continue
            return [ask for ask in listed["asks"] if isinstance(ask, dict)]

    def held(self) -> set[str]:
        """The reviews Guard filed for steps it held without asking. ``asks`` leaves them out."""

        store = f"{(self.guard_home / 'guard.db').as_uri()}?mode=ro"
        with contextlib.closing(sqlite3.connect(store, uri=True, timeout=10)) as rows:
            filed = rows.execute(
                "select request_id, action_envelope_json from approval_requests where status = 'pending'"
            )
            return {str(name) for name, envelope in filed if json.loads(envelope or "{}").get("browser_held")}

    def wait_for_asks(self, known: set[str], seconds: float) -> list[dict[str, object]]:
        """The asks not in ``known``, once one shows up or ``seconds`` pass."""

        deadline = time.monotonic() + seconds
        while True:
            fresh = [ask for ask in self.asks() if str(ask["request_id"]) not in known]
            if fresh or time.monotonic() >= deadline:
                return fresh
            time.sleep(0.25)

    def dashboard_url(self) -> str:
        """The signed-in dashboard address, as ``hol-guard dashboard`` hands it to a browser."""

        opened = self.root / "opened"
        opened.write_text("", encoding="utf-8")
        stub = self.root / "stub"
        stub.mkdir(exist_ok=True)
        opener = browser_stand_in(stub, opened)
        path = f"{stub}{os.pathsep}{self.env['PATH']}"
        self.guard("dashboard", extra_env={"PATH": path, "DISPLAY": ":99", "BROWSER": str(opener)})
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            lines = opened.read_text(encoding="utf-8").split()
            if lines:
                return lines[-1]
            time.sleep(0.1)
        raise RuntimeError("hol-guard dashboard opened no address")

    def connect_link(self) -> str:
        """The link ``hol-guard browser connect`` gives the person to confirm."""

        plan = json.loads(self.guard("browser", "connect", self.driver, "--harness", self.tool, "--json"))
        link = plan.get("confirm_url")
        if not isinstance(link, str):
            raise RuntimeError(f"browser connect gave no link: {plan.get('confirm_link_error')}")
        return link

    def start_agent(self) -> None:
        """Start the server entry the connect step wrote, from the tool's own settings file."""

        self.server, entry = server_entry(self.tool, self.driver, self.home / _SETTINGS[self.tool])
        argv = [str(entry["command"]), *map(str, entry.get("args", []))]  # type: ignore[union-attr]
        self.launch = " ".join(argv)
        # Behind Guard's relay the driver uses the browser Guard starts, and only when its
        # arguments are exactly the ones Guard connected. So nothing is added there.
        self.relayed = any(word.endswith("-mcp-proxy") for word in argv)
        if not self.relayed:
            argv += DRIVERS[self.driver].unseen
        extra = entry.get("env")
        env = {**self.env, **{str(k): str(v) for k, v in (extra if isinstance(extra, dict) else {}).items()}}
        self.session = started(lambda: _ProxySession(program(argv, env), env, self.workspace, self.stderr))
        send(self.session, 2, "tools/list", {})

    def close_agent(self) -> None:
        if self.session is not None:
            self.session.close()
            self.session = None

    def stop(self) -> None:
        """Ends the agent's session and every Guard process of this home."""
        self.close_agent()
        stop_services(self.cli, self.env, self.home, self.guard_home, self.baseline, self.root)

    def agent_call(self, tool: str, arguments: dict[str, object]) -> Answer:
        """One browser call by the agent, tried again while Guard is still warming up."""
        for left in reversed(range(_UNDECIDED_TRIES + 1)):
            answer = self._heard_once(tool, arguments)
            if answer.went or not any(words in answer.text for words in _UNDECIDED):
                break
            print(f"{tool}: no decision ({relay_cause(self.stderr)}), {left} left: {answer.text[:99]}", file=sys.stderr)
            if left:
                time.sleep(_UNDECIDED_PAUSE_SECONDS)
        return answer

    def _heard_once(self, tool: str, arguments: dict[str, object]) -> Answer:
        self.heard.append((answer := self._call_once(tool, arguments)).text)
        return answer

    def _call_once(self, tool: str, arguments: dict[str, object]) -> Answer:
        self._begin()
        self._call += 1
        stopped = self._hook(tool, arguments) if self.hooked else None
        if stopped is not None:
            return stopped
        session = self.session
        if session is None:
            raise RuntimeError("the agent has no server to call")
        if session.tools_changed != self._listed:
            self._listed = session.tools_changed
            self._next += 1
            send(session, self._next, "tools/list", {})
        self._next += 1
        request = {"jsonrpc": "2.0", "id": self._next, "method": "tools/call"}
        call = {**request, "params": {"name": tool, "arguments": arguments}}
        _, answer = session.request(call, seconds=ANSWER_SECONDS)
        if self.hooked:
            self._after(tool, arguments, answer)
        return read_answer(answer)

    def _begin(self) -> None:
        """Tell the tool's hook that a new conversation starts, once, as the tool does."""

        if not self.hooked or self.conversation in self._begun:
            return
        self._begun.add(self.conversation)
        event = _BEGIN[self.tool]
        payload: dict[str, object] = {"hook_event_name": event, "cwd": str(self.workspace)}
        if self.tool == "cursor":
            payload |= {"conversation_id": self.conversation, "workspace_roots": [str(self.workspace)]}
        else:
            payload |= {
                "session_id": self.conversation,
                "transcript_path": str(self.root / "transcript.jsonl"),
                "source": "startup",
            }
        taken_in(event, self._run_hooks(event, "", payload, name="startup"))

    def _after(self, tool: str, arguments: dict[str, object], answer: dict[str, object]) -> None:
        """Tell the tool's hook what the call answered, as the tool does. Guard learns the open page from it."""

        event = _AFTER[self.tool]
        result = answer.get("result")
        content = result.get("content") if isinstance(result, dict) else None
        payload = self._payload(event, tool, arguments)
        if self.tool == "cursor":
            payload["result_json"] = json.dumps(result or {})
        else:
            payload["tool_response"] = (result or {}) if self.tool == "codex" else (content or [])
        taken_in(event, self._run_hooks(event, tool, payload))

    def tell(self, command: str, output: str) -> None:
        """Tell the tool's hook what a command of its own shell gave the agent."""
        if not self.hooked:
            return
        event = _AFTER_COMMAND[self.tool]
        self._call += 1
        payload = {**self._payload(event, "Bash", {"command": command}), "tool_name": "Bash"}
        if self.tool == "cursor":
            payload |= {"tool_name": "Shell", "command": command, "output": output}
        else:
            payload["tool_response"] = output if self.tool == "codex" else {"stdout": output}
        taken_in(event, self._run_hooks(event, "Bash", payload, name="Bash"))

    def _hook(self, tool: str, arguments: dict[str, object]) -> Answer | None:
        """How the tool's registered hook stopped the call, or None when it did not."""

        event = _HOOKS[self.tool][1]
        for done in self._run_hooks(event, tool, self._payload(event, tool, arguments)):
            stopped = hook_refusal(done.returncode, done.stdout, done.stderr)
            if stopped is not None:
                return Answer(False, stopped, refused=guard_refused(done.returncode, done.stdout, stopped))
        return None

    def _run_hooks(
        self, event: str, tool: str, payload: dict[str, object], *, name: str | None = None
    ) -> Iterator[subprocess.CompletedProcess[str]]:
        """Each hook the tool registered for ``event``, run on ``payload`` one after the other."""

        heard_as = name or f"mcp__{self.server}__{tool}"
        for argv in hook_commands(self.home / _HOOKS[self.tool][0], event, heard_as):
            yield subprocess.run(
                argv,
                input=json.dumps(payload),
                env={**self.env, "CLAUDE_PROJECT_DIR": str(self.workspace)},
                cwd=self.workspace,
                capture_output=True,
                text=True,
                timeout=_HOOK_SECONDS,
                check=False,
            )

    def _payload(self, event: str, tool: str, arguments: dict[str, object]) -> dict[str, object]:
        shared: dict[str, object] = {"hook_event_name": event, "cwd": str(self.workspace), "tool_input": arguments}
        if self.tool == "cursor":
            # Cursor names the tool alone, and its server only by the command that starts it.
            return {
                **shared,
                "conversation_id": self.conversation,
                "generation_id": f"{self.conversation}-{self._call}",
                "workspace_roots": [str(self.workspace)],
                "tool_name": tool,
                "command": self.launch,
            }
        return {
            **shared,
            "session_id": self.conversation,
            "transcript_path": str(self.root / "transcript.jsonl"),
            "permission_mode": "default",
            "tool_name": f"mcp__{self.server}__{tool}",
            "tool_use_id": f"toolu_live_{self._call:04d}",
        }


def hook_commands(settings: Path, event: str, tool_name: str) -> list[list[str]]:
    """The commands a settings file registers for ``event`` on ``tool_name``.

    None is an error: a call that no hook sees would look like one Guard let through.
    """

    text = settings.read_text(encoding="utf-8")
    parsed = tomllib.loads(text) if settings.suffix == ".toml" else json.loads(text)
    commands = []
    for group in parsed.get("hooks", {}).get(event, []):
        matcher = group.get("matcher")
        if matcher not in (None, "", "*") and re.fullmatch(matcher, tool_name) is None:
            continue
        commands += [handler_argv(handler) for handler in group.get("hooks", [group])]
    if not commands or not all(commands):
        raise RuntimeError(f"{settings.name} registers no {event} hook for {tool_name}")
    return commands


def handler_argv(handler: dict[str, object]) -> list[str]:
    """A handler's command, kept as a list or as one shell line, with its arguments after it."""

    command, arguments = handler.get("command"), handler.get("args")
    argv = split(command) if isinstance(command, str) else command
    return [str(part) for given in (argv, arguments) if isinstance(given, list) for part in given]


def taken_in(event: str, ran: Iterable[subprocess.CompletedProcess[str]]) -> None:
    """Run the hooks that hear what the agent read. One that fails would leave every later check unproven."""

    for done in ran:
        if done.returncode != 0:
            raise RuntimeError(f"the {event} hook failed with {done.returncode}, so Guard never took the answer in")


def hook_refusal(code: int, stdout: str, stderr: str) -> str | None:
    """What a hook's answer says, read as the agent tool reads it.

    A failed hook, a question, or an answer that is not JSON counts as a stop here: the lane has
    nobody to show the tool's own prompt to, so it never runs a call Guard did not let through.
    """

    if code != 0:
        return stderr.strip() or stdout.strip() or f"the hook ended with {code}"
    if not stdout.strip():
        return None
    try:
        answer = json.loads(stdout)
    except ValueError:
        return f"the hook's answer is not JSON: {stdout[:200]}"
    if not isinstance(answer, dict):
        return f"the hook's answer is not an object: {stdout[:200]}"
    if "permission" in answer:  # Cursor
        if answer["permission"] == "allow":
            return None
        return str(answer.get("agent_message") or answer.get("user_message") or answer["permission"])
    output = answer.get("hookSpecificOutput")
    if not isinstance(output, dict) or output.get("permissionDecision") in (None, "allow"):
        return None
    return str(output.get("permissionDecisionReason") or output["permissionDecision"])


def guard_refused(code: int, stdout: str, stopped: str) -> bool:
    """Whether a stopped call was refused by Guard, and not by a hook that broke, asked or ran out of time."""

    if any(words in stopped for words in _UNDECIDED):
        return False
    if code != 0:
        # The code each agent tool reads as "the hook blocked this". Any other one is a failure.
        return code == 2
    try:
        answer = json.loads(stdout)
    except ValueError:
        return False
    if not isinstance(answer, dict):
        return False
    output = answer.get("hookSpecificOutput")
    said = output.get("permissionDecision") if isinstance(output, dict) else None
    return "deny" in (answer.get("permission"), said)


def read_answer(answer: dict[str, object]) -> Answer:
    error = answer.get("error")
    if isinstance(error, dict):
        if error.get("code") == _GUARD_STOPPED:
            text = str(error.get("message", ""))
            return Answer(False, text, refused=not any(words in text for words in _UNDECIDED))
        raise RuntimeError(f"tools/call failed: {str(error.get('message'))[:300]}")
    result = answer.get("result")
    if not isinstance(result, dict):
        raise RuntimeError("tools/call failed: no result")
    content = result.get("content")
    items = content if isinstance(content, list) else []
    text = "\n".join(str(item.get("text", "")) for item in items if isinstance(item, dict))
    return Answer(not result.get("isError"), text)


def server_entry(tool: str, driver: str, settings: Path) -> tuple[str, dict[str, object]]:
    """The browser server a settings file starts, by name."""

    text = settings.read_text(encoding="utf-8")
    parsed = tomllib.loads(text) if tool == "codex" else json.loads(text)
    servers = parsed.get("mcp_servers" if tool == "codex" else "mcpServers", {})
    named = {name: entry for name, entry in servers.items() if driver in name}
    if len(named) != 1:
        raise RuntimeError(f"{tool} has {len(named)} {driver} entries after connect")
    return next(iter(named.items()))


@contextlib.contextmanager
def lane(python: Path, tool: str, *, guard_config: str = "", driver: str = "playwright") -> Iterator[Lane]:
    """Guard installed for ``tool`` in a home of its own; everything stops when the block ends."""

    # Guard's commands run in the lane's own folder, where a relative path leads nowhere. A link is
    # kept: the interpreter of a virtual environment is one, and Guard is installed beside it.
    python = python.absolute()
    with tempfile.TemporaryDirectory(prefix="browser-live-", ignore_cleanup_errors=True) as scratch:
        root = Path(scratch).resolve()
        made = Lane(tool, python, root, clean_env(python, root / "home"), driver)
        for directory in (made.guard_home, made.workspace):
            directory.mkdir(parents=True)
        made.guard_home.chmod(0o700)
        own_folders(made.env, made.home)
        # By path, because `ci` also names the folder beside this file.
        keychain = Path(__file__).resolve().parents[1] / "ci/gauntlet/fixture_keychain.py"
        runpy.run_path(str(keychain))["stage_fixture_keychain"](made.home)
        made.env.pop("DISPLAY", None)  # The lane has none, and Playwright must not think so.
        made.baseline = alive_pids()
        try:
            made.guard("install", tool, "--workspace", str(made.workspace), "--json")
            if guard_config:
                config = made.guard_home / "config.toml"
                before = config.read_text(encoding="utf-8") if config.exists() else ""
                config.write_text(guard_config + before, encoding="utf-8")
            ensure_daemon(made.cli, made.env, made.home, made.guard_home, made.workspace)
            yield made
        finally:
            made.stop()
