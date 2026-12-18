"""The installer's native Claude SessionStart lane and the Python command it falls back to."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from contextlib import contextmanager, nullcontext
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import claude_hook_entry, native_caller
from codex_plugin_scanner.guard.harness_context import HarnessContext
from tests.native_runtime_stamp import stamp_native_runtime

_REPO = Path(__file__).resolve().parents[1]
_RUST_SOURCE = _REPO / "rust" / "crates" / "guard-runtime" / "src" / "claude_session_start.rs"
_RUST_ARGV = _REPO / "rust" / "crates" / "guard-runtime" / "src" / "adapters" / "harness_adapter" / "claude_argv.rs"
_RUST_BRIDGE_HARNESS = _REPO / "rust" / "crates" / "guard-runtime" / "src" / "claude_hook_bridge_harness.rs"
_CURSOR_ENV = ("CURSOR_VERSION", "CURSOR_PROJECT_DIR", "CURSOR_TRACE_ID", "CURSOR_SESSION_ID", "CURSOR_TRANSCRIPT_PATH")
_HOOK_FEATURE = "claude-hook-bridge-v1"
_SESSION_START_FEATURE = "claude-session-start-v1"
_BOTH_FEATURES = (_HOOK_FEATURE, _SESSION_START_FEATURE)
_MODE = "session-start"
_SESSION_MARKER = claude_hook_entry.CLAUDE_GUARD_SESSION_START_HOOK_MARKER

posix_only = pytest.mark.skipif(os.name == "nt", reason="these lane fixtures are POSIX only")


def _own_home_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> HarnessContext:
    home = tmp_path / "home 雪 'quote'"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    workspace = tmp_path / 'work "quoted"'
    workspace.mkdir()
    return HarnessContext(home_dir=home, workspace_dir=workspace, guard_home=home / ".hol-guard")


def _python_argv(context: HarnessContext) -> tuple[str, ...]:
    return claude_hook_entry.claude_argv("python_session_start", context)


def _handler(argv: tuple[str, ...] | list[str]) -> dict[str, object]:
    return {"type": "command", "command": argv[0], "args": list(argv[1:]), "timeout": 10}


def _use_runtime(monkeypatch: pytest.MonkeyPatch, runtime: Path, features: tuple[str, ...]) -> None:
    runtime.write_bytes(b"runtime")
    stamp_native_runtime(monkeypatch, runtime, features)
    monkeypatch.setattr(claude_hook_entry, "load_guard_daemon_url", lambda _guard_home: "http://127.0.0.1:43123")


@posix_only
def test_installer_writes_the_native_lane_when_the_runtime_offers_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = _own_home_context(tmp_path, monkeypatch)
    runtime = tmp_path / "hol-guard-runtime"
    _use_runtime(monkeypatch, runtime, _BOTH_FEATURES)

    argv = claude_hook_entry.claude_argv("session_start", context)

    assert argv[:4] == (
        str(runtime),
        "claude-hook-bridge",
        _MODE,
        _SESSION_MARKER,
    )
    lane = json.loads(argv[4])
    python_argv = _python_argv(context)
    assert lane["fallback_command"] == list(python_argv)
    assert python_argv[1] == "-c"
    assert lane["home"] == str(Path.home())
    assert lane["home_dir"] == str(context.home_dir)
    # The build of the runtime that answered, as `<version>+<sha>`.
    assert re.fullmatch(r"[^+]+\+[^+]+", lane["runtime_build"])


@posix_only
def test_lane_describes_exactly_the_daemon_hook_the_refresh_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = _own_home_context(tmp_path, monkeypatch)
    _use_runtime(monkeypatch, tmp_path / "hol-guard-runtime", _BOTH_FEATURES)
    url = "http://127.0.0.1:43123"

    lane = json.loads(claude_hook_entry.claude_argv("session_start", context)[4])
    daemon_argv = claude_hook_entry.claude_argv("daemon", context)

    assert tuple(lane["daemon_hook_command"]) == daemon_argv[:3]
    bridge_config = json.loads(daemon_argv[3])
    assert bridge_config.pop("fallback_daemon_url") == url
    assert bridge_config == lane["bridge_config"]


@posix_only
@pytest.mark.parametrize(
    "features",
    [
        pytest.param(None, id="native-runtime-missing"),
        pytest.param((_HOOK_FEATURE,), id="session-start-feature-missing"),
    ],
)
def test_installer_keeps_the_python_command_without_the_native_lane(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    features: tuple[str, ...] | None,
) -> None:
    context = _own_home_context(tmp_path, monkeypatch)
    if features is None:
        monkeypatch.setattr(native_caller, "_native_runtime", lambda: None)
    else:
        _use_runtime(monkeypatch, tmp_path / "hol-guard-runtime", features)

    argv = claude_hook_entry.claude_argv("session_start", context)

    assert argv == _python_argv(context)
    assert argv[1] == "-c"


@posix_only
def test_installer_keeps_the_python_command_for_another_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    context = _own_home_context(tmp_path, monkeypatch)
    other = HarnessContext(home_dir=tmp_path / "other", workspace_dir=None, guard_home=context.guard_home)
    (tmp_path / "other").mkdir()
    _use_runtime(monkeypatch, tmp_path / "hol-guard-runtime", _BOTH_FEATURES)

    assert claude_hook_entry.claude_argv("session_start", other)[1] == "-c"


def test_rust_lane_constants_match_the_installer() -> None:
    source = _RUST_SOURCE.read_text(encoding="utf-8")

    def rust_const(name: str, text: str = source) -> str:
        match = re.search(rf'const {name}: &str = "([^"]*)";', text)
        assert match is not None, name
        return match.group(1)

    assert rust_const("SESSION_START_MODE") == _MODE
    assert rust_const("SESSION_START_MODE", _RUST_ARGV.read_text(encoding="utf-8")) == _MODE
    assert rust_const("SESSION_START_MARKER") == _SESSION_MARKER
    assert rust_const("SESSION_START_FEATURE") == _SESSION_START_FEATURE
    # The hook bridge, not the session-start lane, decides whether Cursor runs
    # the hook, so its markers are the ones that must match the installer's.
    bridge = _RUST_BRIDGE_HARNESS.read_text(encoding="utf-8")
    for key in _CURSOR_ENV:
        assert f'"{key}"' in bridge
        assert f'"{key}"' not in source


@posix_only
def test_compiled_lane_hands_a_stale_session_to_the_python_command(native_hook_force: Path, tmp_path: Path) -> None:
    fallback = [sys.executable, "-c", "import sys; print('fallback', sys.argv[1:], sys.stdin.read())", "a b", "雪"]
    lane = {
        "fallback_command": fallback,
        "home": str(tmp_path),
        "home_dir": str(tmp_path),
        "runtime_build": "0.0.0+stale",
        "daemon_hook_command": [
            str(native_hook_force),
            "claude-hook-bridge",
            claude_hook_entry.CLAUDE_GUARD_DAEMON_HOOK_MARKER,
        ],
        "bridge_config": {"state_path": str(tmp_path / "daemon-state.json"), "fallback_command": ["x"], "query": ""},
    }
    argv = (
        str(native_hook_force),
        "claude-hook-bridge",
        _MODE,
        _SESSION_MARKER,
        json.dumps(lane),
    )

    completed = subprocess.run(
        argv, input='{"hook_event_name":"SessionStart"}', capture_output=True, text=True, timeout=30
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "fallback ['a b', '雪'] {\"hook_event_name\":\"SessionStart\"}\n"


@posix_only
def test_python_refresh_moves_an_upgraded_install_back_onto_the_native_lane(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = _own_home_context(tmp_path, monkeypatch)
    runtime = tmp_path / "hol-guard-runtime"
    _use_runtime(monkeypatch, runtime, _BOTH_FEATURES)
    stale = list(claude_hook_entry.claude_argv("session_start", context))
    lane = json.loads(stale[4])
    lane["runtime_build"] = "0.0.0+" + "b" * 40
    stale[4] = json.dumps(lane)
    user_hook = {"type": "command", "command": "echo mine"}
    settings_path = context.home_dir / ".claude" / "settings.json"
    settings_path.parent.mkdir()
    settings_path.write_text(
        json.dumps(
            {
                "hooks": {
                    "SessionStart": [
                        {"matcher": "startup", "hooks": [user_hook]},
                        {"hooks": [_handler(stale)]},
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    claude_hook_entry.refresh_claude_hooks(
        home_dir=context.home_dir, workspace_dir=context.workspace_dir, guard_home=context.guard_home
    )

    entries = json.loads(settings_path.read_text(encoding="utf-8"))["hooks"]["SessionStart"]
    handlers = [handler for entry in entries for handler in entry["hooks"]]
    assert user_hook in handlers
    argvs = [(handler["command"], *handler["args"]) for handler in handlers if handler != user_hook]
    lanes = [argv for argv in argvs if argv[2:3] == (_MODE,)]
    expected = claude_hook_entry.claude_argv("session_start", context)
    assert lanes == [expected] * 4
    # The runtime stamps its own build; the stale one is gone.
    assert json.loads(lanes[0][4])["runtime_build"] != "0.0.0+" + "b" * 40


@pytest.mark.parametrize(
    "mode",
    [
        "old_peer",
        "old_reentrant_peer",
        "registered_owner",
        "lifecycle_lease",
        "owned",
        "resident_facts",
        "write_failed",
        "malformed_reply",
        "malformed_capability",
    ],
)
def test_refresh_negotiates_ownership_and_only_retries_a_facts_challenge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    from codex_plugin_scanner.guard import native_context, native_owned
    from codex_plugin_scanner.guard import native_harness_client as client
    from codex_plugin_scanner.guard import native_runner_authority as authority

    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path / "guard")
    resident_home = tmp_path / "carrier"
    monkeypatch.setattr(native_context, "_resolve_digest_home", lambda _home: resident_home)
    adapter = {"harness": "claude-code"}
    if mode != "old_peer":
        adapter["owned_refresh"] = "invalid" if mode == "malformed_capability" else True
    if mode != "old_reentrant_peer":
        adapter["owned_refresh_reentrant"] = True
    if mode in {"registered_owner", "old_reentrant_peer"}:
        monkeypatch.setattr(
            native_owned,
            "owner_request",
            lambda *_args, **_kwargs: {"owner": "existing-owner", "client_pid": 42, "thread": 12, "held_dirs": []},
        )
    elif mode == "lifecycle_lease":
        owner_request = native_owned.owner_request

        def leased_request(*args, **kwargs):
            return {
                **owner_request(*args, **kwargs),
                "held_dirs": [{"identity": str(context.guard_home), "lease": "l1"}],
            }

        monkeypatch.setattr(native_owned, "owner_request", leased_request)
    description = {"adapters": [adapter]}
    monkeypatch.setattr(client, "describe", lambda: description)
    monkeypatch.setattr(client, "wire_context", lambda _context: {})
    observed = []
    transactions = []

    @contextmanager
    def legacy_transaction(guard_home, target, *, actor, check_pending):
        transactions.append((guard_home, target, actor, check_pending))
        yield

    def answer(kind, request, **bounds):
        assert kind == "harness_adapter"
        op = request["op"]
        observed.append((op, request, bounds))
        if op == "describe":
            assert bounds["guard_home"] == resident_home
            return description
        if op == "claude_refresh_owned":
            assert request["native_live_facts"] is (mode == "resident_facts")
        if mode == "resident_facts":
            assert "facts" not in request
            return {"path": str(tmp_path / "settings.json"), "text": "{}"}
        if "facts" not in request:
            return {"reply": {"facts": None}}
        assert json.loads(request["facts"]) == {"daemon_url": "http://127.0.0.1:43123"}
        if mode == "write_failed":
            raise authority.NativeRunnerAuthorityError("native_runner_authority_unbound")
        if mode == "malformed_reply":
            return {"reply": {"facts": None}}
        return {"path": str(tmp_path / "settings.json"), "text": "{}"}

    monkeypatch.setattr(native_owned, "codex_install_transaction", legacy_transaction)
    monkeypatch.setattr(authority, "native_runner_authority", answer)
    serving = (
        nullcontext() if mode == "resident_facts" else claude_hook_entry.serving_daemon_url("http://127.0.0.1:43123")
    )
    with serving:
        if mode == "write_failed":
            with pytest.raises(authority.NativeRunnerAuthorityError, match="unbound"):
                claude_hook_entry._refresh_owned(context)
        elif mode == "malformed_capability":
            with pytest.raises(ValueError, match="capability is malformed"):
                claude_hook_entry._refresh_owned(context)
        elif mode == "malformed_reply":
            with pytest.raises(ValueError, match="answer is malformed"):
                claude_hook_entry._refresh_owned(context)
        else:
            claude_hook_entry._refresh_owned(context)

    ops = [op for op, _, _ in observed]
    if mode == "malformed_capability":
        assert ops == ["describe"]
    elif mode == "resident_facts":
        assert ops == ["describe", "claude_refresh_owned"]
    elif mode in {"old_peer", "old_reentrant_peer"}:
        assert ops == ["describe", "refresh", "refresh"]
        assert transactions == [
            (context.guard_home, context.guard_home / "managed", "adapter.claude-code.refresh_runtime_hook_urls", True)
        ]
    else:
        assert ops == ["describe", "claude_refresh_owned", "claude_refresh_owned"]
        _, first, first_bounds = observed[1]
        _, second, second_bounds = observed[2]
        assert 0 < second["deadline_ms"] <= first["deadline_ms"] <= 5000
        assert first_bounds["deadline_monotonic"] == second_bounds["deadline_monotonic"]
        assert first_bounds["guard_home"] == second_bounds["guard_home"] == resident_home
        if mode == "registered_owner":
            assert first["owner"] == second["owner"] == "existing-owner"
            assert first["client_pid"] == second["client_pid"] == 42
            assert first["thread"] == second["thread"] == 12
        else:
            assert first["actor"] == second["actor"] == "adapter.claude-code.refresh_runtime_hook_urls"
        if mode == "lifecycle_lease":
            assert first["held_dirs"] == second["held_dirs"] == [{"identity": str(context.guard_home), "lease": "l1"}]
    if mode not in {"old_peer", "old_reentrant_peer"}:
        assert transactions == []
