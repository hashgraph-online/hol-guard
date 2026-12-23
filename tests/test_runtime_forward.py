"""The context CLI and MCP tools only carry data to and from the native runtime."""

from __future__ import annotations

import io
import json
import os
import queue
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_context, native_recovery_store
from codex_plugin_scanner.guard.cli import runtime_forward
from codex_plugin_scanner.guard.config import resolve_guard_home
from codex_plugin_scanner.guard.mcp import native_tools
from codex_plugin_scanner.guard.mcp.server import GuardMCPServer

_TOOL = {
    "name": "get_context_status",
    "description": "Read this connection's native context status.",
    "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    "annotations": {"read_only": True, "destructive": False, "idempotent": True, "open_world": False},
}


class _Pipe:
    """The runtime process's stdin: answers each line on its stdout."""

    def __init__(self, process: _Process) -> None:
        self._process = process

    def write(self, data: bytes) -> None:
        self._process.lines.append(json.loads(data))
        self._process.answer(json.loads(data))

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self._process.stdout.put(b"")


class _Out:
    def __init__(self) -> None:
        self._lines: queue.Queue[bytes] = queue.Queue()

    def put(self, line: bytes) -> None:
        self._lines.put(line)

    def readline(self) -> bytes:
        return self._lines.get()


class _Process:
    def __init__(self, argv: list[str], *, silent: bool = False) -> None:
        self.argv = argv
        self.lines: list[dict[str, object]] = []
        self.stdout = _Out()
        self.stdin = _Pipe(self)
        self.silent = silent
        self.killed = False

    def answer(self, message: dict[str, object]) -> None:
        if self.silent:
            self.stdout.put(b"")
            return
        op = message["op"]
        if op == "catalog" or op == "tools":
            reply: dict[str, object] = {"tools": [_TOOL]}
        elif op == "call":
            reply = {"known": True, "text": '{"ok":true}'}
        else:
            reply = {"closed": True}
        self.stdout.put(json.dumps(reply).encode() + b"\n")

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:
        self.killed = True


@pytest.fixture
def prerequisite(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    homes: list[Path] = []

    def ensure(home: Path, **_: object) -> bool:
        homes.append(home)
        return True

    monkeypatch.setattr(native_context, "ensure_resident_prerequisite", ensure)
    monkeypatch.setattr(native_recovery_store, "recovery_runtime_path", lambda feature: f"/runtime/{feature}")
    return homes


@pytest.fixture
def processes(monkeypatch: pytest.MonkeyPatch, prerequisite: list[Path]) -> list[_Process]:
    started: list[_Process] = []

    def popen(argv: list[str], **_: object) -> _Process:
        started.append(_Process(list(argv)))
        return started[-1]

    monkeypatch.setattr(subprocess, "Popen", popen)
    return started


def _args(forward_args: list[str], **overrides: object) -> SimpleNamespace:
    values: dict[str, object] = {
        "forward_command": "context",
        "guard_home": None,
        "json": False,
        "forward_help": False,
        "forward_args": forward_args,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_cli_hands_every_argument_and_the_resolved_home_to_the_runtime(
    monkeypatch, prerequisite, tmp_path: Path
) -> None:
    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=3, stdout=b"from runtime\n")

    monkeypatch.setattr(subprocess, "run", run)
    out = io.StringIO()
    args = _args(["switch", "--guard-home", str(tmp_path), "--job-id", "j", "cigar-1"], json=True)
    assert runtime_forward.run_forward(args, output_stream=out) == 3
    assert out.getvalue() == "from runtime\n"
    home = str(resolve_guard_home(str(tmp_path)))
    runtime = f"/runtime/{runtime_forward.FEATURE}"
    assert calls == [[runtime, "context", "--guard-home", home, "--json", "switch", "--job-id", "j", "cigar-1"]]
    assert [str(path) for path in prerequisite] == [home]


_INCOMPLETE = [["off", "--guard-home"], ["off", "--guard-home", "--json"], ["--guard-home="]]


@pytest.mark.parametrize("forward_args", _INCOMPLETE)
def test_cli_rejects_a_guard_home_flag_without_a_folder(monkeypatch, prerequisite, forward_args) -> None:
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("ran the runtime"))
    out = io.StringIO()
    assert runtime_forward.run_forward(_args(forward_args), output_stream=out) == 2
    assert prerequisite == []


def test_cli_reports_a_missing_runtime_as_json_when_asked(monkeypatch, prerequisite, tmp_path: Path) -> None:
    def missing(feature: str) -> str:
        raise RuntimeError(feature)

    monkeypatch.setattr(native_recovery_store, "recovery_runtime_path", missing)
    out = io.StringIO()
    args = _args(["status", "--json"], guard_home=str(tmp_path))
    assert runtime_forward.run_forward(args, output_stream=out) == 1
    assert json.loads(out.getvalue()) == {
        "schema": "guard-context-assistance-cli.v1",
        "status": "unavailable",
        "code": "native_runtime_unavailable",
    }
    out = io.StringIO()
    assert runtime_forward.run_forward(_args(["status"], guard_home=str(tmp_path)), output_stream=out) == 1
    assert "native runtime is unavailable" in out.getvalue()


def test_mcp_keeps_one_runtime_process_for_the_connection(processes, tmp_path: Path) -> None:
    server = GuardMCPServer(tmp_path)
    tool = next(tool for tool in server.list_tools() if tool.name == "get_context_status")
    assert tool.description == _TOOL["description"] and tool.annotations.readOnlyHint
    assert server.call_tool("get_context_status", {"extra": 1}).text == '{"ok":true}'
    assert server.call_tool("get_context_status", {}).text == '{"ok":true}'
    server._native.close()
    assert len(processes) == 1
    process = processes[0]
    assert process.argv[1:] == ["context-mcp", "--guard-home", str(tmp_path)]
    assert [line["op"] for line in process.lines] == ["tools", "catalog", "call", "call", "close"]
    assert process.lines[2]["arguments"] == {"extra": 1}
    assert all("session" not in line for line in process.lines)


def test_mcp_never_replaces_a_runtime_that_may_have_paired(monkeypatch, prerequisite, tmp_path: Path) -> None:
    started: list[_Process] = []

    def popen(argv: list[str], **_: object) -> _Process:
        started.append(_Process(list(argv), silent=True))
        return started[-1]

    monkeypatch.setattr(subprocess, "Popen", popen)
    session = native_tools.NativeToolSession(tmp_path)
    assert session.allowed() == []
    assert started[0].killed
    assert json.loads(session.call("get_context_status", {}))["ok"] is False
    assert session.names() == frozenset()
    assert len(started) == 1


def test_mcp_waits_before_trying_a_missing_runtime_again(monkeypatch, prerequisite, tmp_path: Path) -> None:
    attempts: list[str] = []

    def broken(argv: list[str], **_: object) -> _Process:
        attempts.append(argv[0])
        raise OSError("gone")

    monkeypatch.setattr(subprocess, "Popen", broken)
    session = native_tools.NativeToolSession(tmp_path)
    assert session.allowed() == [] and session.names() == frozenset()
    assert json.loads(session.call("get_context_status", {}))["ok"] is False
    assert len(attempts) == 1


@pytest.mark.parametrize("command", ["context", "ctx"])
def test_ctx_is_a_short_name_for_context(monkeypatch, prerequisite, tmp_path: Path, command: str) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"")

    monkeypatch.setattr(subprocess, "run", run)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
        [command, "--guard-home", str(tmp_path), "status", "--json"]
    )
    assert run_guard_command(args, output_stream=io.StringIO()) == 0
    assert calls[0][1] == "context" and calls[0][-2:] == ["status", "--json"]


@pytest.mark.parametrize(
    "words",
    [
        ["status", "--help"],
        ["status", "-h"],
        ["status", "--guard-home", "elsewhere", "--help"],
        ["status", "--help", "--json"],
        ["--help"],
    ],
)
def test_context_help_never_prepares_the_home(monkeypatch, prerequisite, words: list[str]) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"usage")

    monkeypatch.setattr(subprocess, "run", run)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(["ctx", *words])
    assert run_guard_command(args, output_stream=io.StringIO()) == 0
    assert prerequisite == []
    assert "--guard-home" not in calls[0]
    assert {"--help", "-h"} & set(calls[0])


def test_a_help_flag_given_as_a_value_is_no_help_request(monkeypatch, prerequisite, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"")

    monkeypatch.setattr(subprocess, "run", run)
    home = ["--guard-home", str(tmp_path)]
    assert runtime_forward.run_forward(_args(["switch", *home, "--job-id", "-h"]), output_stream=io.StringIO()) == 0
    metrics = _args(
        home,
        forward_command="metrics",
        forward_needs_resident=False,
        forward_flags=["--exclude-harness", "-h"],
    )
    assert runtime_forward.run_forward(metrics, output_stream=io.StringIO()) == 0
    assert all(call[2:4] == home for call in calls)
    assert len(prerequisite) == 1


def test_metrics_forwards_without_preparing_the_resident(monkeypatch, prerequisite, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"{}\n")

    monkeypatch.setattr(subprocess, "run", run)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
        ["metrics", "--guard-home", str(tmp_path), "--json", "--days", "7"]
    )
    assert run_guard_command(args, output_stream=io.StringIO()) == 0
    assert prerequisite == []
    assert calls[0][1] == "metrics"
    assert calls[0][2:] == ["--guard-home", str(tmp_path), "--json", "--days", "7"]


def test_metrics_keeps_every_value_flag_in_order(monkeypatch, prerequisite, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"")

    monkeypatch.setattr(subprocess, "run", run)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
        [
            "metrics",
            "--days",
            "3",
            "--exclude-harness",
            "harness-a",
            "--guard-home",
            str(tmp_path),
            "--exclude-harness=harness-b",
            "--until",
            "2026-01-08",
        ]
    )
    assert run_guard_command(args, output_stream=io.StringIO()) == 0
    assert prerequisite == []
    assert calls[0][2:] == [
        "--guard-home",
        str(tmp_path),
        "--days",
        "3",
        "--exclude-harness",
        "harness-a",
        "--exclude-harness",
        "harness-b",
        "--until",
        "2026-01-08",
    ]


def test_sandbox_entry_forwards_its_action_and_harnesses(monkeypatch, prerequisite, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"{}\n")

    monkeypatch.setattr(subprocess, "run", run)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
        ["sandbox", "--guard-home", str(tmp_path), "entry", "on", "--harness", "codex", "--json"]
    )
    assert run_guard_command(args, output_stream=io.StringIO()) == 0
    assert prerequisite == []
    assert calls[0][1] == "sandbox"
    assert calls[0][2:4] == ["--guard-home", str(tmp_path)]
    assert calls[0][4:] == ["entry", "on", "--harness", "codex", "--json"]


def test_sandbox_envelope_leaves_the_harness_output_on_the_terminal(monkeypatch, prerequisite, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[tuple[list[str], object]] = []
    waits: list[str] = []

    class Session:
        def __init__(self, argv: list[str], **options: object) -> None:
            calls.append((list(argv), options.get("stdout")))

        def wait(self) -> int:
            # Ctrl-C reaches the launcher first; the runtime still finishes
            # its final sync and exits with the harness's status.
            waits.append("wait")
            if len(waits) == 1:
                raise KeyboardInterrupt
            return 3

    monkeypatch.setattr(subprocess, "Popen", Session)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
        ["sandbox", "--guard-home", str(tmp_path), "envelope", "--harness", "codex", "--", "agent", "-p", "task"]
    )
    output = io.StringIO()
    assert run_guard_command(args, output_stream=output) == 3
    argv, stdout = calls[0]
    assert argv[1:4] == ["sandbox", "--guard-home", str(tmp_path)]
    assert argv[4:6] == ["envelope", "--harness"]
    assert argv[-3:] == ["agent", "-p", "task"]
    assert stdout is None
    assert waits == ["wait", "wait"]
    assert output.getvalue() == ""


def test_undo_restore_forwards_its_action_and_target(monkeypatch, prerequisite, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"{}\n")

    monkeypatch.setattr(subprocess, "run", run)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
        ["undo", "--guard-home", str(tmp_path), "restore", "--path", "docs/example.txt", "--json"]
    )
    assert run_guard_command(args, output_stream=io.StringIO()) == 0
    assert prerequisite == []
    assert calls[0][1] == "undo"
    assert calls[0][2:4] == ["--guard-home", str(tmp_path)]
    assert calls[0][4:] == ["restore", "--path", "docs/example.txt", "--json"]


def test_effects_summary_forwards_its_action_and_session(monkeypatch, prerequisite, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"{}\n")

    monkeypatch.setattr(subprocess, "run", run)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
        ["effects", "--guard-home", str(tmp_path), "summary", "--session", "s1", "--json"]
    )
    assert run_guard_command(args, output_stream=io.StringIO()) == 0
    assert prerequisite == []
    assert calls[0][1] == "effects"
    assert calls[0][2:4] == ["--guard-home", str(tmp_path)]
    assert calls[0][4:] == ["summary", "--session", "s1", "--json"]


def _metrics(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> tuple[list[list[str]], int, io.StringIO]:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(command: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(command))
        return SimpleNamespace(returncode=0, stdout=b"")

    monkeypatch.setattr(subprocess, "run", run)
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(["metrics", *argv])
    out = io.StringIO()
    code = run_guard_command(args, output_stream=out)
    return calls, code, out


def _no_migration(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    from codex_plugin_scanner.guard import config

    def refuse(*_: object, **__: object) -> Path:
        raise AssertionError("a read-only command resolved the home through the migrating path")

    monkeypatch.setattr(config, "resolve_guard_home", refuse)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))


def test_metrics_reads_a_legacy_home_in_place(monkeypatch, prerequisite, tmp_path: Path) -> None:
    legacy = tmp_path / ".holguard"
    legacy.mkdir()
    (legacy / "guard.db").write_bytes(b"")
    _no_migration(monkeypatch, tmp_path)
    calls, code, _ = _metrics(["--days", "7"], monkeypatch)
    assert code == 0
    assert calls[0][2:] == ["--guard-home", str(legacy), "--days", "7"]
    assert not (tmp_path / ".hol-guard").exists()
    assert legacy.is_dir()


def test_metrics_prefers_the_canonical_home_when_it_holds_state(monkeypatch, prerequisite, tmp_path: Path) -> None:
    for name in (".holguard", ".hol-guard"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "guard.db").write_bytes(b"")
    _no_migration(monkeypatch, tmp_path)
    calls, _, _ = _metrics([], monkeypatch)
    assert calls[0][2:] == ["--guard-home", str(tmp_path / ".hol-guard")]


def test_metrics_skips_an_empty_canonical_home_for_a_legacy_store(monkeypatch, prerequisite, tmp_path: Path) -> None:
    legacy = tmp_path / ".holguard"
    legacy.mkdir()
    (legacy / "guard.db").write_bytes(b"")
    (tmp_path / ".hol-guard").mkdir()
    _no_migration(monkeypatch, tmp_path)
    calls, _, _ = _metrics([], monkeypatch)
    assert calls[0][2:] == ["--guard-home", str(legacy)]


def test_metrics_reports_an_unreadable_canonical_home_instead_of_a_legacy_store(
    monkeypatch, prerequisite, tmp_path: Path
) -> None:
    legacy = tmp_path / ".holguard"
    legacy.mkdir()
    (legacy / "guard.db").write_bytes(b"")
    canonical = tmp_path / ".hol-guard"
    canonical.mkdir()
    _no_migration(monkeypatch, tmp_path)
    real_scandir = os.scandir

    def scandir(path: object) -> object:
        if Path(str(path)) == canonical:
            raise PermissionError(str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    calls, code, out = _metrics(["--json"], monkeypatch)
    assert calls == []
    assert code == 1
    assert json.loads(out.getvalue())["status"] == "unavailable"


def test_metrics_with_a_named_store_needs_no_home(monkeypatch, prerequisite, tmp_path: Path) -> None:
    _no_migration(monkeypatch, tmp_path)
    store = str(tmp_path / "copy.db")
    calls, code, _ = _metrics(["--db", store, "--json"], monkeypatch)
    assert code == 0
    assert calls[0][2:] == ["--json", "--db", store]
    assert prerequisite == []


def test_metrics_reports_its_own_schema_when_the_runtime_is_missing(monkeypatch, prerequisite, tmp_path: Path) -> None:
    def missing(feature: str) -> str:
        raise RuntimeError(feature)

    monkeypatch.setattr(native_recovery_store, "recovery_runtime_path", missing)
    _, code, out = _metrics(["--guard-home", str(tmp_path), "--json"], monkeypatch)
    assert code == 1
    assert json.loads(out.getvalue()) == {
        "schema": "guard-friction-metrics.v1",
        "status": "unavailable",
        "code": "native_runtime_unavailable",
    }


def test_sandbox_envelope_forwards_the_harness_command_unread(monkeypatch, prerequisite, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    class Session:
        def __init__(self, argv: list[str], **options: object) -> None:
            calls.append(list(argv))

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", Session)
    tail = ["agent", "--help", "--guard-home", "agent-state", "--json"]
    args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
        ["sandbox", "--guard-home", str(tmp_path), "envelope", "--harness", "codex", "--", *tail]
    )
    output = io.StringIO()
    assert run_guard_command(args, output_stream=output) == 0
    argv = calls[0]
    # Guard's home is prepared and passed once; the command's own flags are
    # neither help for Guard, JSON for Guard, nor Guard's home.
    assert argv[1:4] == ["sandbox", "--guard-home", str(tmp_path)]
    assert argv.count("--guard-home") == 2
    assert argv[-len(tail) :] == tail
    assert "--json" not in argv[: -len(tail)]
    assert output.getvalue() == ""


def test_sandbox_envelope_reads_strict_and_check_as_flags() -> None:
    from codex_plugin_scanner.guard.cli.runtime_forward import _envelope_tail

    forwarded = ["envelope", "--check", "--guard-home", "guard-home", "--strict", "--harness", "codex", "agent", "-p"]
    head, tail = _envelope_tail("sandbox", forwarded)
    # Neither flag takes the next option as its value, so Guard's home and
    # the harness stay Guard's, and the command starts at its first word.
    assert head == forwarded[:7]
    assert tail == ["agent", "-p"]


def test_metrics_forwards_snapshot_switches_in_order(monkeypatch, prerequisite, tmp_path: Path) -> None:
    from codex_plugin_scanner.cli import _build_parser
    from codex_plugin_scanner.guard.cli.commands_router import run_guard_command

    calls: list[list[str]] = []

    def run(argv: list[str], **_: object) -> SimpleNamespace:
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout=b"{}\n")

    monkeypatch.setattr(subprocess, "run", run)
    for switch in ("--snapshot", "--from-snapshots"):
        args = _build_parser("hol-guard", program_mode="hol-guard").parse_args(
            ["metrics", switch, "--guard-home", str(tmp_path), "--days", "30"]
        )
        assert run_guard_command(args, output_stream=io.StringIO()) == 0
    assert all(call[1] == "metrics" for call in calls)
    assert all(isinstance(part, str) and part for call in calls for part in call)
    assert all(call.count(switch) == 1 for switch, call in zip(("--snapshot", "--from-snapshots"), calls, strict=True))
    assert [switch in call for switch, call in zip(("--snapshot", "--from-snapshots"), calls, strict=True)] == [
        True,
        True,
    ]
    assert "--from-snapshots" not in calls[0]
    assert prerequisite == []
