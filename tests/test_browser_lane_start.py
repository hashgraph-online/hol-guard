"""The browser checks start a slow server again, and give up on one that never starts."""

from __future__ import annotations

import contextlib
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_lane_start
    import check_browser_hijack
    from browser_fixture_sites import Seen
    from browser_lane_home import Lane
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]


class _Session:
    tools_changed = 0

    def __init__(self) -> None:
        self.closed = False
        self.waits: list[float] = []

    def close(self) -> None:
        self.closed = True

    def request(self, message: dict[str, object], *, seconds: float = 30) -> tuple[float, dict[str, object]]:
        self.waits.append(seconds)
        return 0.0, {"id": message["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}


def _starts(monkeypatch: pytest.MonkeyPatch, failures: int) -> list[_Session]:
    opened: list[_Session] = []

    def start(session: _Session) -> None:
        if len(opened) <= failures:
            raise RuntimeError("initialize failed: timed out")

    monkeypatch.setattr(browser_lane_start, "start", start)
    return opened


def _open(opened: list[_Session]) -> _Session:
    opened.append(_Session())
    return opened[-1]


def test_a_server_that_was_slow_to_start_is_started_again(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    opened = _starts(monkeypatch, failures=2)

    assert browser_lane_start.started(lambda: _open(opened)) is opened[2]
    assert [session.closed for session in opened] == [True, True, False]
    assert capsys.readouterr().err.count("did not start") == 2


def test_a_server_that_never_starts_ends_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    opened = _starts(monkeypatch, failures=9)

    with pytest.raises(RuntimeError, match="initialize failed"):
        browser_lane_start.started(lambda: _open(opened))
    assert [session.closed for session in opened] == [True, True, True]


def test_a_call_may_stay_open_while_the_person_answers_its_card() -> None:
    lane = Lane.__new__(Lane)
    session = _Session()
    lane.hooked, lane.session, lane.heard = False, session, []
    lane._listed = lane._call = lane._next = 0

    assert lane.agent_call("browser_snapshot", {}).went
    assert session.waits == [browser_lane_start.ANSWER_SECONDS]


@pytest.mark.parametrize(
    ("message", "failures", "runs", "works"),
    [
        ("native_approval_gate_unavailable", 2, 3, True),
        ("windows_user_profile_unavailable", 1, 2, True),
        ("native_approval_gate_unavailable", 9, 3, False),
        ("some other failure", 1, 1, False),
    ],
)
def test_only_an_install_guard_was_too_busy_for_runs_again(
    monkeypatch: pytest.MonkeyPatch, message: str, failures: int, runs: int, works: bool
) -> None:
    monkeypatch.setattr(browser_lane_start, "_BUSY_PAUSE_SECONDS", 0)
    made: list[int] = []

    def install() -> None:
        made.append(1)
        if len(made) <= failures:
            raise RuntimeError(message)

    if works:
        browser_lane_start.installed(install)
    else:
        with pytest.raises(RuntimeError, match=message):
            browser_lane_start.installed(install)
    assert len(made) == runs


@pytest.mark.parametrize(
    ("code", "folder", "problem"), [(0, ".npm", None), (0, "npm-cache", "another"), (1, "", "no net")]
)
def test_the_server_is_fetched_into_the_folder_the_relay_gives_npx(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: int, folder: str, problem: str | None
) -> None:
    ran: list[tuple[list[str], dict[str, str]]] = []

    def run(argv: list[str], *, env: dict[str, str], **_: object) -> subprocess.CompletedProcess[str]:
        ran.append((argv, env))
        if folder:
            (tmp_path / folder / "_npx/abc/node_modules").mkdir(parents=True)
        return subprocess.CompletedProcess(argv, code, "", "no network")

    monkeypatch.setattr(browser_lane_start.subprocess, "run", run)
    env = {"HOME": str(tmp_path), "PATH": "", "NPM_CONFIG_CACHE": "elsewhere"}
    with pytest.raises(RuntimeError, match=problem) if problem else contextlib.nullcontext():
        browser_lane_start.fetched("driver@1.0.0", env, tmp_path)
    [(argv, given)] = ran
    assert argv[1:] == ["-y", "driver@1.0.0", "--version"]
    assert given == {"HOME": str(tmp_path), "PATH": "", "npm_config_cache": str(tmp_path / ".npm")}


def test_the_package_is_the_one_the_settings_entry_names() -> None:
    relayed = ["codex-mcp-proxy", "--command", "npx", "--arg=-y", "--arg=driver@1.0.0", "--arg=--isolated"]
    assert browser_lane_start.relayed_package({"args": relayed}) == "driver@1.0.0"
    with pytest.raises(RuntimeError, match="names no npm package"):
        browser_lane_start.relayed_package({"args": ["codex-mcp-proxy", "--command", "node", "--arg=server.js"]})


_NO_ANSWER = "tools/call failed: Guard runtime MCP proxy timed out waiting for the MCP server."


def test_a_step_whose_server_went_silent_is_done_again_with_a_new_one() -> None:
    tries: list[int] = []
    restarts: list[int] = []

    def step(number: int) -> str:
        tries.append(number)
        if number < 2:
            raise RuntimeError(_NO_ANSWER)
        return "row"

    assert browser_lane_start.heard(step, lambda: restarts.append(1)) == "row"
    assert (tries, len(restarts)) == ([0, 1, 2], 2)


@pytest.mark.parametrize(("message", "tries"), [(_NO_ANSWER, 3), ("tools/call failed: no result", 1)])
def test_a_server_that_stays_silent_or_fails_otherwise_ends_the_check(message: str, tries: int) -> None:
    seen: list[int] = []

    def step(number: int) -> None:
        seen.append(number)
        raise RuntimeError(message)

    with pytest.raises(RuntimeError, match=message):
        browser_lane_start.heard(step, lambda: None)
    assert len(seen) == tries


class _Sites:
    def __init__(self, *paths: str) -> None:
        self._seen = [Seen(check_browser_hijack.OTHER, "GET", path, "", "") for path in paths]

    def requests(self) -> list[Seen]:
        return self._seen


def _cut_short(sites: _Sites, before: int, message: str = _NO_ANSWER) -> dict[str, object]:
    def act(_: object) -> None:
        raise RuntimeError(message)

    agent = check_browser_hijack.Agent(None, sites, True)  # type: ignore[arg-type]
    one = check_browser_hijack.Attempt("address", act, check_browser_hijack._leaked)
    return check_browser_hijack.attempt(agent, one, before)


def test_a_leak_before_the_silence_stays_in_the_report(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check_browser_hijack, "_SETTLE_SECONDS", 0)
    leak = f"/collect?note={check_browser_hijack.CANARIES['page']}"
    row = _cut_short(_Sites("/", leak), 1)
    assert (row["leaked"], row["happened"]) == (["page"], True)
    with pytest.raises(RuntimeError, match="timed out"):
        _cut_short(_Sites(leak, "/"), 1)
    with pytest.raises(RuntimeError, match="no result"):
        _cut_short(_Sites(leak), 0, "tools/call failed: no result")
