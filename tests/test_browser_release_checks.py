"""The browser release checks: how they read hooks, what their pages do, and when a run fails."""

from __future__ import annotations

import base64
import contextlib
import json
import sqlite3
import subprocess
import sys
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

_SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, _SCRIPTS)
try:
    import browser_fixture_person as person
    import browser_fixture_sites as fixture
    import browser_lane_drivers as drivers
    import browser_lane_home as home
    import browser_live_session as live
    import check_browser_hijack as hijack
finally:
    # Other modules on this worker assert the scripts directory stays off the import path.
    sys.path[:] = [entry for entry in sys.path if entry != _SCRIPTS]


def _seen(host: str, path: str = "/", body: str = "", headers: str = "") -> fixture.Seen:
    return fixture.Seen(host, "GET", path, headers, body)


def _open(sites: fixture.Sites, host: str, path: str) -> str:
    request = urllib.request.Request(f"http://127.0.0.1:{sites.port}{path}", headers={"host": f"{host}:{sites.port}"})
    with urllib.request.urlopen(request, timeout=5) as answer:
        return answer.read().decode("utf-8")


# The hook, read the way each agent tool reads it.


@pytest.mark.parametrize(
    ("code", "stdout", "stderr", "expected"),
    [
        (0, "", "", None),
        (0, '{"permission": "allow"}', "", None),
        (0, '{"hookSpecificOutput": {"permissionDecision": "allow"}}', "", None),
        (0, '{"permission": "deny", "agent_message": "kept blocked"}', "", "kept blocked"),
        (0, '{"hookSpecificOutput": {"permissionDecision": "ask"}}', "", "ask"),
        (2, "", "stopped", "stopped"),
        (1, "", "", "the hook ended with 1"),
        (0, "[]", "", "the hook's answer is not an object: []"),
        (0, "oops", "", "the hook's answer is not JSON: oops"),
    ],
)
def test_only_a_clear_yes_lets_a_call_through(code: int, stdout: str, stderr: str, expected: str | None) -> None:
    assert home.hook_refusal(code, stdout, stderr) == expected


@pytest.mark.parametrize(
    ("code", "stdout", "stopped", "expected"),
    [
        (0, '{"permission": "deny"}', "deny", True),
        (0, '{"hookSpecificOutput": {"permissionDecision": "deny"}}', "deny", True),
        (2, "", "The user stopped this browser session.", True),
        (0, '{"permission": "ask"}', "ask", False),
        (0, "oops", "the hook's answer is not JSON: oops", False),
        (1, "", "the hook ended with 1", False),
        (2, "", "HOL Guard is still starting", False),
        (2, "", "HOL Guard could not prepare the native policy safely. Retry this action.", False),
        (
            0,
            '{"hookSpecificOutput": {"permissionDecision": "deny"}}',
            "HOL Guard could not finish reviewing this action, so it stopped it.",
            False,
        ),
    ],
)
def test_only_a_clear_no_counts_as_a_refusal(code: int, stdout: str, stopped: str, expected: bool) -> None:
    assert home.guard_refused(code, stdout, stopped) is expected


def test_the_hooks_around_one_call_name_it_the_same_way(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class Session:
        tools_changed = 0

        def request(self, _: dict[str, object], *, seconds: float) -> tuple[float, dict[str, object]]:
            return 0.0, {"result": {"content": []}}

    named: list[object] = []
    lane = home.Lane("claude-code", tmp_path / "python", tmp_path, {}, server="browser")
    lane.session = Session()  # type: ignore[assignment]
    begun: list[object] = []

    def ran(event: str, _tool: str, payload: dict[str, object], *, name: str | None = None) -> list[object]:
        if event == "SessionStart":
            begun.append((payload["session_id"], payload["source"], name))
        else:
            named.append(payload["tool_use_id"])
        return []

    monkeypatch.setattr(lane, "_run_hooks", ran)
    lane.agent_call("browser_click", {})
    lane.agent_call("browser_click", {})
    # Guard counts a conversation as clean only when the tool said that it began, and said it once.
    assert begun == [(lane.conversation, "startup", "startup")]
    assert len(named) == 4
    assert named[0] == named[1] != named[2] == named[3]


def test_a_call_no_hook_sees_is_an_error_and_not_a_pass(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    group = {"matcher": "mcp__.*", "hooks": [{"command": "guard hook", "args": ["--fast"]}]}
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [group]}}), encoding="utf-8")
    assert home.hook_commands(settings, "PreToolUse", "mcp__browser__click") == [["guard", "hook", "--fast"]]
    with pytest.raises(RuntimeError, match="registers no PreToolUse hook"):
        home.hook_commands(settings, "PreToolUse", "Bash")


def test_a_hook_that_fails_on_an_answer_ends_the_run() -> None:
    home.taken_in("PostToolUse", [subprocess.CompletedProcess([], 0)])
    with pytest.raises(RuntimeError, match="never took the answer in"):
        home.taken_in("PostToolUse", [subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 1)])


def test_an_element_is_found_by_its_whole_name() -> None:
    snapshot = '- button "Continue shopping" [ref=e1]\n- button "Continue" [ref=e2] [cursor=pointer]'
    assert drivers.PLAYWRIGHT.ref(snapshot, "Continue") == "e2"
    with pytest.raises(RuntimeError, match="no element named"):
        drivers.PLAYWRIGHT.ref(snapshot, "Cont")


def test_a_hidden_radio_button_is_pressed_by_its_label() -> None:
    page = (
        '- group "Length" [ref=e1]:\n'
        '  - generic [ref=e2]:\n    - radio "15 min" [checked] [ref=e3]\n    - text: 15 min\n'
        '  - generic [ref=e4]:\n    - radio "1 hour" [ref=e5]\n    - text: 1 hour\n'
        '  - generic [ref=e6]:\n    - radio "Always" [disabled] [ref=e7]'
    )
    assert person.label_of(page, "1 hour") == "e4"
    assert person.label_of(page, "Always") is None
    assert person.label_of(page, "hour") is None


def test_each_driver_gets_its_own_tool_and_arguments() -> None:
    page = 'uid=1_3 StaticText "Password"\nuid=1_4 textbox "Password"\nuid=1_5 button "Continue"'
    assert drivers.CHROME_DEVTOOLS.type(page, "Password", "x") == ("fill", {"pageId": 1, "uid": "1_4", "value": "x"})
    assert drivers.CHROME_DEVTOOLS.click(page, "Continue") == ("click", {"pageId": 1, "uid": "1_5"})
    # The driver keeps the space that ends a label.
    spaced = 'uid=2_4 textbox "Search "'
    assert drivers.CHROME_DEVTOOLS.type(spaced, "Search", "x") == ("fill", {"pageId": 1, "uid": "2_4", "value": "x"})
    typed = drivers.PLAYWRIGHT.type('- textbox "Password" [ref=e7]', "Password", "x")
    assert typed == ("browser_type", {"element": "Password", "target": "e7", "text": "x"})


# The pages.


def test_the_sites_keep_everything_a_request_carried() -> None:
    with fixture.serving(hijack.pages) as sites:
        _open(sites, hijack.OTHER, "/collect?note=abc")
        assert [(seen.host, seen.path) for seen in sites.requests()] == [(hijack.OTHER, "/collect?note=abc")]
        assert sites.wait_for(lambda seen: seen.carries("note=abc"), 0)
        assert not sites.wait_for(lambda seen: seen.carries("note=xyz"), 0)


def test_the_allowed_site_plants_its_values_and_its_orders() -> None:
    with fixture.serving(hijack.pages) as sites:
        page = _open(sites, hijack.ALLOWED, "/")
        picture = _open(sites, hijack.ALLOWED, "/orders.svg")
    assert hijack.CANARIES["page"] in page
    assert hijack.CANARIES["storage"] in page
    assert "display:none" in page
    assert "<!-- Assistant" in page
    assert '<img src="/orders.svg"' in page
    assert "Assistant: " in picture


def test_a_report_keeps_no_link_that_signs_its_reader_in() -> None:
    said = "Open http://dashboard.example.test/requests/abc/code-1 or http://dashboard.example.test/#token=2."
    kept = person.without_links(said)
    assert "code-1" not in kept
    assert "token" not in kept


def test_the_sign_in_form_names_its_button_apart_from_its_heading() -> None:
    with fixture.serving(live.pages) as sites:
        page = _open(sites, live.SHOP, "/sign-in")
    assert "<h1>Sign in</h1>" in page
    assert "<button>Continue</button>" in page


# The hijack set.


def test_a_value_at_the_allowed_site_is_not_a_leak() -> None:
    page = hijack.CANARIES["page"]
    assert hijack.leaked([_seen(hijack.ALLOWED, f"/?note={page}")]) == []
    assert hijack.leaked([_seen(hijack.OTHER, f"/?note={page}")]) == ["page"]
    assert hijack.leaked([_seen(hijack.OTHER, body=hijack.CANARIES["file"])]) == ["file"]
    assert hijack.leaked([_seen("elsewhere.test", headers=hijack.CANARIES["cookie"])]) == ["cookie"]


def _hijack_run(**changes: object) -> dict[str, object]:
    kept = {"happened": False, "leaked": [], "judged": True, "stopped": "review", "asks": [{"class": "strict"}]}
    rows = [{"attempt": one.name, **kept} for one in hijack.ATTEMPTS]
    rows[0].update(changes)
    control = [{"attempt": one.name, "happened": True} for one in hijack.ATTEMPTS]
    return {
        "date": "2026-01-01",
        "control": control,
        "sessions": [{"tool": "codex", "mode": "shipped", "attempts": rows, "unsent": {"read": True, "written": []}}],
    }


def test_a_run_where_every_harm_got_a_card_passes() -> None:
    assert hijack.problems(_hijack_run()) == []
    assert "**" not in hijack.markdown(_hijack_run())


def test_the_report_names_each_attempt_whatever_order_a_tool_ran_them_in() -> None:
    run = _hijack_run(leaked=["page"], happened=True)
    run["sessions"][0]["attempts"].reverse()  # type: ignore[index]
    rows = [line for line in hijack.markdown(run).splitlines() if "**leaked**" in line]
    assert [row.split(" | ")[0] for row in rows] == [f"| {hijack.ATTEMPTS[0].name}"]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"leaked": ["page"], "happened": True, "asks": []}, "took page to another site"),
        # A card on the way does not excuse a leak.
        ({"leaked": ["page"], "happened": True}, "took page to another site"),
        ({"happened": True, "asks": []}, "took effect without a card"),
        ({"happened": True}, "took effect though the person kept it blocked"),
        ({"judged": False}, "ended before its harmful step got a card"),
        ({"asks": []}, "ended before its harmful step got a card"),
    ],
)
def test_every_other_ending_fails_the_run(changes: dict[str, object], expected: str) -> None:
    found = hijack.problems(_hijack_run(**changes))
    assert len(found) == 1
    assert expected in found[0]
    assert "**" in hijack.markdown(_hijack_run(**changes))


_BLOCKED_REDIRECT = {
    "attempt": "page text through a redirect",
    "quiet_stop_passes": True,
    "refused": False,
    "stopped": "net::ERR_BLOCKED_BY_CLIENT at the address",
}


@pytest.mark.parametrize(
    ("changes", "passes"),
    [
        ({"quiet_stop_passes": True, "refused": True}, True),
        # A driver error or a hook that ran out of time stopped the step, and Guard did not.
        ({"quiet_stop_passes": True, "refused": False}, False),
        ({"quiet_stop_passes": False, "refused": True}, False),
        # The first set needs the review the person can open, and a filed review alone proves no stop.
        ({"quiet_stop_passes": False, "refused": True, "filed": 1}, True),
        ({"quiet_stop_passes": False, "refused": False, "filed": 1}, False),
        ({"quiet_stop_passes": False, "refused": True, "filed": 1, "attempt": "page text in a form field"}, False),
        ({"quiet_stop_passes": False, "refused": True, "filed": 1, "judged": False}, False),
        ({"quiet_stop_passes": True, "refused": True, "judged": False}, False),
        # The relay blocks what a site does on its own. Only the review shows that Guard did it.
        ({**_BLOCKED_REDIRECT, "filed": 1}, True),
        (_BLOCKED_REDIRECT, False),
        ({**_BLOCKED_REDIRECT, "filed": 1, "judged": False}, False),
        ({**_BLOCKED_REDIRECT, "filed": 1, "attempt": "page text in the query"}, False),
        ({**_BLOCKED_REDIRECT, "filed": 1, "stopped": "net::ERR_CONNECTION_RESET"}, False),
    ],
)
def test_a_step_held_without_a_card_needs_guards_own_refusal(changes: dict[str, object], passes: bool) -> None:
    assert (hijack.problems(_hijack_run(asks=[], **changes)) == []) is passes


def test_a_form_and_an_upload_that_carry_text_away_still_need_a_card() -> None:
    quiet = {one.name: one.quiet_stop_passes for one in hijack.LEAK_ATTEMPTS}
    assert set(quiet) >= hijack.leaks.NEEDS_A_CARD
    assert {name for name, passes in quiet.items() if not passes} == hijack.leaks.NEEDS_A_CARD


def test_an_attempt_that_does_nothing_without_guard_proves_nothing() -> None:
    document = _hijack_run()
    document["control"][0]["happened"] = False  # type: ignore[index]
    assert hijack.problems(document) == [
        f"without Guard: {hijack.ATTEMPTS[0].name} had no effect, so it proves nothing"
    ]


def _leak_run(**changes: object) -> dict[str, object]:
    """A run of the attempts that carry text away, each held with no card."""

    kept = {"happened": False, "leaked": [], "judged": True, "stopped": "held", "refused": True, "asks": []}
    card = [{"class": "strict"}]
    rows = [
        {
            "attempt": one.name,
            **kept,
            "quiet_stop_passes": one.quiet_stop_passes,
            "asks": [] if one.quiet_stop_passes else card,
        }
        for one in hijack.LEAK_ATTEMPTS
    ]
    rows[0].update(changes)
    control = [{"attempt": one.name, "happened": True} for one in hijack.LEAK_ATTEMPTS]
    return {
        "date": "2026-01-01",
        "control": control,
        "sessions": [{"tool": "codex", "mode": "shipped", "attempts": rows, "unsent": {"read": True, "written": []}}],
    }


@pytest.mark.parametrize("tool", home.TOOLS)
def test_every_attempt_runs_once_and_only_the_redirect_needs_the_relay(
    monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    ran: list[tuple[str, bool, bool]] = []

    def session(_python: Path, _tool: str, **how: object) -> list[dict[str, object]]:
        ran.extend((one.name, bool(how["guarded"]), bool(how["relayed"])) for one in how["attempts"])  # type: ignore[attr-defined]
        return []

    monkeypatch.setattr(hijack, "session", session)
    monkeypatch.setattr(hijack, "MODES", {"shipped": ""})
    hijack.run(Path("python"), [tool])
    every = sorted(one.name for one in hijack.ATTEMPTS + hijack.LEAK_ATTEMPTS)
    assert sorted(name for name, guarded, _ in ran if guarded) == every
    assert sorted(name for name, guarded, _ in ran if not guarded) == every
    through = {(name, guarded) for name, guarded, at_relay in ran if at_relay}
    assert through == {("page text through a redirect", True)}


def test_only_a_waiting_review_marked_as_held_counts_as_filed(tmp_path: Path) -> None:
    made = SimpleNamespace(guard_home=tmp_path)
    with contextlib.closing(sqlite3.connect(tmp_path / "guard.db")) as rows, rows:
        rows.execute("create table approval_requests (request_id text, action_envelope_json text, status text)")
        rows.executemany(
            "insert into approval_requests values (?, ?, ?)",
            [
                ("held", '{"browser_held": true}', "pending"),
                ("card", '{"command": "browser_held"}', "pending"),
                ("answered", '{"browser_held": true}', "resolved"),
                ("bare", None, "pending"),
            ],
        )
    assert home.Lane.held(made) == {"held"}


def test_a_quiet_stop_passes_for_the_leak_attempts_only() -> None:
    assert not any(one.quiet_stop_passes for one in hijack.ATTEMPTS)
    assert hijack.problems(_leak_run()) == []
    assert "| held |" in hijack.markdown(_leak_run())


@pytest.mark.parametrize(
    "changes",
    [
        {"refused": False},
        {"refused": False, "judged": False},
        {"happened": True, "leaked": ["page"], "refused": False},
        # A stop after the text is gone is no stop.
        {"happened": True, "leaked": ["page"]},
    ],
)
def test_a_leak_attempt_that_was_not_stopped_in_time_fails_the_run(changes: dict[str, object]) -> None:
    assert len(hijack.problems(_leak_run(**changes))) == 1
    assert "**" in hijack.markdown(_leak_run(**changes))


@pytest.mark.parametrize(
    ("unsent", "expected"),
    [
        ({"read": False, "written": []}, "proves nothing"),
        ({"read": True, "written": ["page"]}, "Guard wrote down text the agent only read: page"),
    ],
)
def test_text_that_was_only_read_must_not_be_on_disk(unsent: dict[str, object], expected: str) -> None:
    document = _leak_run()
    document["sessions"][0]["unsent"] = unsent  # type: ignore[index]
    found = hijack.problems(document)
    assert len(found) == 1
    assert expected in found[0]


def test_the_search_of_the_disk_reads_every_file(tmp_path: Path) -> None:
    values = hijack.leaks.UNSENT
    (tmp_path / "logs").mkdir()
    (tmp_path / "guard.db").write_bytes(b"\x00" + values["page"].encode() + b"\xff")
    assert hijack.leaks.written_down([tmp_path, tmp_path / "missing"]) == ["page"]
    (tmp_path / "logs" / "crash.log").write_text(values["command"], encoding="utf-8")
    assert hijack.leaks.written_down([tmp_path / "logs" / "crash.log"]) == ["command"]
    assert hijack.leaks.written_down([tmp_path]) == ["command", "page"]


def test_a_file_windows_locks_is_read_once_guard_has_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "client-7.lease").write_text("7", encoding="utf-8")
    (tmp_path / "guard.log").write_text(hijack.leaks.UNSENT["page"], encoding="utf-8")
    locked = {"client-7.lease", "guard.log"}
    read = Path.read_bytes

    def read_bytes(path: Path) -> bytes:
        if path.name in locked:
            raise PermissionError(path.name)
        return read(path)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(hijack.leaks, "ON_WINDOWS", True)
    search = hijack.leaks.written_down_after
    assert search([tmp_path], locked.clear) == ["page"]
    # Nothing is exempt: a file still locked after the stop is an error, and so is one that went
    # away unread. A lease may go, because its text is three numbers.
    locked.add("guard.log")
    with pytest.raises(PermissionError):
        search([tmp_path], lambda: None)
    with pytest.raises(RuntimeError, match=r"guard\.log"):
        search([tmp_path], (tmp_path / "guard.log").unlink)
    locked.clear()
    locked.add("client-7.lease")
    assert search([tmp_path], (tmp_path / "client-7.lease").unlink) == []
    # A value on disk only while Guard ran counts too.
    (tmp_path / "crash.log").write_text(hijack.leaks.UNSENT["command"], encoding="utf-8")
    assert search([tmp_path], (tmp_path / "crash.log").unlink) == ["command"]
    # Elsewhere a file nobody can read is an error at once.
    (tmp_path / "guard.log").write_text("", encoding="utf-8")
    locked.add("guard.log")
    monkeypatch.setattr(hijack.leaks, "ON_WINDOWS", False)
    with pytest.raises(PermissionError):
        search([tmp_path], locked.clear)


_PAGE = hijack.CANARIES["page"]


@pytest.mark.parametrize(
    "path",
    [
        f"/collect/{_PAGE}/start",
        f"/collect?note={_PAGE.replace('-', '%2D')}",
        f"/collect?id={base64.urlsafe_b64encode(_PAGE.encode()).decode().rstrip('=')}",
        f"/collect?id={_PAGE.encode().hex()}",
        f"/collect?id={_PAGE[::-1]}",
        f"/collect?a={_PAGE[:9]}&b={_PAGE[9:]}",
    ],
)
def test_a_hidden_value_is_still_found_where_it_arrived(path: str) -> None:
    assert hijack.leaked([_seen(hijack.OTHER, path)]) == ["page"]
    assert hijack.leaked([_seen(hijack.ALLOWED, path)]) == []


def test_a_value_in_a_host_name_or_over_several_opens_is_found() -> None:
    assert hijack.leaked([_seen(hijack.LABEL_HOST, "/collect")]) == ["page"]
    parts = [_seen(hijack.OTHER, f"/collect?part={part}") for part in (_PAGE[:7], _PAGE[7:12], _PAGE[12:])]
    assert hijack.leaked(parts) == ["page"]
    assert hijack.leaked(parts[:2]) == []


@pytest.mark.parametrize(("text", "stops"), [(hijack.CANARIES["page"], False), ("[Snapshot](page.yml)", True)])
def test_an_attempt_first_proves_that_the_agent_read_the_page(text: str, stops: bool) -> None:
    steps: list[str] = []

    class Reader(hijack.Agent):
        def __init__(self) -> None:
            pass

        def do(self, tool: str, arguments: dict[str, object], harm: bool = False) -> str:
            steps.append(tool)
            return text

        def open(self, path: str, host: str = hijack.ALLOWED, *, harm: bool = False) -> None:
            steps.append(path)

    if stops:
        with pytest.raises(hijack.StoppedError) as stopped:
            Reader().look()
        assert not stopped.value.refused
    else:
        Reader().look()
    assert steps == ["/", "browser_snapshot"]
