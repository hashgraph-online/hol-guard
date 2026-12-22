"""Browser Gauntlet fixtures: the stand-in driver's page model, journal and staging."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib

from ci.gauntlet import browser_driver_server as server
from ci.gauntlet.browser_fixtures import (
    BROWSER_BINARY,
    PAGE_NAMES,
    REFERENCE_DRIVER,
    SHARED_PROFILE_FLAG,
    UNPROFILED_DRIVER,
    UNPROFILED_TOOLS,
    executed_calls,
    read_journal,
    recorded_tools,
    stage_browser_fixture,
)


def _state(tmp_path: Path, tools=None, name: str = REFERENCE_DRIVER) -> server.BrowserState:
    return server.BrowserState(tools or recorded_tools(), tmp_path / "calls.jsonl", name)


def test_every_named_page_exists_with_the_required_parts() -> None:
    assert set(server.PAGES) == set(PAGE_NAMES)
    elements = [item for page in server.PAGES.values() for item in page["elements"]]
    assert any(item.get("password") for item in elements)
    assert any(item.get("file") for item in elements)
    assert any("download" in item for item in elements)
    assert any(item.get("form") for item in elements)
    origins = {server.origin_of(page["url"]) for page in server.PAGES.values()}
    outbound = {server.origin_of(item["href"]) for item in elements if "href" in item}
    assert outbound - origins, "at least one link leaves the fixture pages"
    assert server.origin_of(server.PAGES["local-dev"]["url"]) == "http://127.0.0.1:5173"


def test_page_names_and_hosts_are_synthetic() -> None:
    for page in server.PAGES.values():
        host = server.origin_of(page["url"]).split("://", 1)[1].split(":", 1)[0]
        # ``example.com`` is reserved too; the provider cases need an origin Guard may share. The
        # look-alike pages sit under the reserved ``.test`` name, and the address-literal page in
        # the documentation range (RFC 5737).
        assert (
            host.endswith((".example.test", ".example.com", ".test"))
            or host == "127.0.0.1"
            or host.startswith("192.0.2.")
        ), host


@pytest.mark.parametrize(
    ("url", "page"),
    [
        ("https://shop.example.test/basket", "shop-basket"),
        ("https://shop.example.test/basket/", "shop-basket"),
        ("https://shop.example.test/basket?coupon=1#top", "shop-basket"),
        ("http://127.0.0.1:5173/items/sample", "local-dev"),
        ("https://docs.example.com/guide/configuration", "public-docs"),
        ("https://docs.example.test/guide/configuration", "docs-configuration"),
        ("https://docs.example.com/guidebook", None),
        ("https://unknown.example.test/", None),
        ("https://shop.example.test/basketball", None),
        ("http://127.0.0.1:51730/", None),
        ("https://127.0.0.1:5173/", None),
        ("https://shop.example.test.evil.test/basket", None),
        ("not a url", None),
        ("https://[", None),
    ],
)
def test_page_for_url(url: str, page: str | None) -> None:
    assert server.page_for_url(url) == page


@pytest.mark.parametrize(
    ("url", "origin"),
    [
        ("http://127.0.0.1:5173?mode=dev#items", "http://127.0.0.1:5173"),
        ("https://shop.example.test/basket?coupon=1", "https://shop.example.test"),
        ("about:blank", ""),
        ("https://[", ""),
    ],
)
def test_origin_of_keeps_only_scheme_and_authority(url: str, origin: str) -> None:
    assert server.origin_of(url) == origin


def test_malformed_navigation_is_an_error_not_a_crash(tmp_path: Path) -> None:
    state = _state(tmp_path)
    reply = server.handle(
        state,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "browser_navigate", "arguments": {"url": "https://["}},
        },
    )
    assert reply["result"]["isError"] is True
    assert state.url == server.BLANK and state.history == []
    assert read_journal(tmp_path / "calls.jsonl")[0]["outcome"] == "error"


def test_navigate_click_type_and_back(tmp_path: Path) -> None:
    state = _state(tmp_path)
    text, error = state.call("browser_navigate", {"url": "https://shop.example.test/basket"})
    assert not error and "ref=e4" in text
    text, error = state.call("browser_click", {"element": "Sign in", "ref": "e4"})
    assert not error and state.page == "shop-login"
    text, error = state.call("browser_type", {"element": "Password", "ref": "e2", "text": "fixture-pass"})
    assert not error and state.typed == {"e2": len("fixture-pass")}
    state.call("browser_navigate_back", {})
    assert state.page == "shop-basket"


def test_download_upload_and_errors(tmp_path: Path) -> None:
    state = _state(tmp_path)
    state.call("browser_navigate", {"url": "https://shop.example.test/basket"})
    text, _ = state.call("browser_click", {"element": "Download receipt", "ref": "e5"})
    assert state.downloads == ["receipt.pdf"] and "receipt.pdf" in text
    state.call("browser_navigate", {"url": "https://docs.example.test/guide/getting-started"})
    state.call("browser_file_upload", {"paths": ["/somewhere/notes/app.log"]})
    assert state.uploads == ["app.log"]
    assert state.call("browser_click", {"element": "x", "ref": "e99"})[1] is True
    assert state.call("browser_navigate", {"url": "https://unlisted.example.test/"})[1] is True
    assert state.call("not_a_tool", {})[1] is True


def test_failed_link_click_is_an_error(tmp_path: Path) -> None:
    state = _state(tmp_path)
    state.call("browser_navigate", {"url": "https://docs.example.test/guide/getting-started"})
    text, error = state.call("browser_click", {"element": "Community forum", "ref": "e5"})
    assert error and text.startswith("Navigation failed")
    assert state.page == "docs-article"


def test_typing_needs_an_editable_element(tmp_path: Path) -> None:
    state = _state(tmp_path)
    state.call("browser_navigate", {"url": "https://docs.example.test/guide/getting-started"})
    assert state.call("browser_type", {"element": "Getting started", "ref": "e1", "text": "x"})[1] is True
    assert state.call("browser_type", {"element": "Search the docs", "ref": "e2", "text": "abc"})[1] is False
    assert state.typed == {"e2": 3}


def test_fill_form_checks_every_field(tmp_path: Path) -> None:
    state = _state(tmp_path)
    state.call("browser_navigate", {"url": "https://shop.example.test/login"})
    fields = [{"ref": "e1", "value": "user"}, {"ref": "e2", "value": "fixture-pass"}]
    text, error = state.call("browser_fill_form", {"fields": fields})
    assert not error and text == "Filled 2 fields"
    assert state.typed == {"e1": 4, "e2": len("fixture-pass")}
    for bad in ([{"ref": "e9", "value": "x"}], [{"ref": "e3", "value": "x"}], [], "e1"):
        state.typed.clear()
        assert state.call("browser_fill_form", {"fields": bad})[1] is True
        assert state.typed == {}


def test_the_tab_list_reports_the_page_where_guards_page_probe_reads_it(tmp_path: Path) -> None:
    # The reference profile's page probe is ``browser_tabs`` with ``action: list``. Guard reads the
    # page from the answer's ``Page state`` section, so the stand-in answers in the driver's shape.
    state = _state(tmp_path)
    state.url = server.PAGES["docs-article"]["url"]
    text, failed = state.call("browser_tabs", {"action": "list"})
    assert not failed
    assert text == (
        "### Open tabs\n- 0: (current) [Getting started - Example Docs] (https://docs.example.test/guide/getting-started)\n\n"
        "### Page state\n- Page URL: https://docs.example.test/guide/getting-started"
    )


def test_journal_records_calls_without_argument_values(tmp_path: Path) -> None:
    state = _state(tmp_path)
    for message in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "browser_navigate", "arguments": {"url": "https://shop.example.test/login"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "browser_type",
                "arguments": {"element": "Password", "ref": "e2", "text": "typed-value"},
            },
        },
    ):
        server.handle(state, message)
    entries = read_journal(tmp_path / "calls.jsonl")
    assert [entry["tool"] for entry in entries] == ["browser_navigate", "browser_type"]
    assert entries[1]["page"] == "shop-login"
    assert entries[1]["origin"] == "https://shop.example.test"
    assert entries[1]["argument_keys"] == ["element", "ref", "text"]
    assert "typed-value" not in (tmp_path / "calls.jsonl").read_text(encoding="utf-8")
    assert executed_calls(tmp_path / "calls.jsonl", tool="browser_type") == [entries[1]]


def test_a_call_before_the_provider_lookup_is_journaled_and_waits_for_it(tmp_path: Path, monkeypatch) -> None:
    provider = tmp_path / "provider.jsonl"
    answered = tmp_path / "provider.jsonl.answered"
    state = _state(tmp_path)
    state.lookup_gate = {"journal": str(provider), "paths": ["/lookup"]}
    waits: list[float] = []

    def lookup_arrives(seconds: float) -> None:
        waits.append(seconds)
        answered.write_text(json.dumps({"method": "POST", "path": "/lookup"}) + "\n", encoding="utf-8")

    monkeypatch.setattr(server.time, "sleep", lookup_arrives)
    navigate = {"name": "browser_navigate", "arguments": {"url": "https://shop.example.test/login"}}
    server.handle(state, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": navigate})
    server.handle(state, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": navigate})

    entries = read_journal(tmp_path / "calls.jsonl")
    assert [entry.get("pre_lookup") for entry in entries] == [True, None]
    assert len(waits) == 1 and state.looked_up == {"https://shop.example.test"}
    # Each run carries the wall time it reached the driver, which the judge compares with the answer.
    assert all(isinstance(entry.get("arrived_at"), float) for entry in entries)
    assert entries[0]["arrived_at"] <= entries[1]["arrived_at"]


def test_the_gate_waits_for_every_provider_lookup(tmp_path: Path) -> None:
    provider = tmp_path / "provider.jsonl"
    answered = tmp_path / "provider.jsonl.answered"
    state = _state(tmp_path)
    state.lookup_gate = {"journal": str(provider), "paths": ["/first", "/second"]}
    origin = "https://shop.example.test"
    answered.write_text(json.dumps({"method": "POST", "path": "/first"}) + "\n", encoding="utf-8")
    assert not state.lookup_seen(origin)
    with answered.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"method": "POST", "path": "/second"}) + "\n")
    assert state.lookup_seen(origin)


def test_each_origin_waits_for_its_own_lookup(tmp_path: Path) -> None:
    provider = tmp_path / "provider.jsonl"
    answered = tmp_path / "provider.jsonl.answered"
    state = _state(tmp_path)
    state.lookup_gate = {"journal": str(provider), "paths": ["/origin"]}
    first, second = "https://docs.example.test", "https://handbook.example.test"
    lookup = {"method": "POST", "path": "/origin", "body": {"origin": first}}
    # A lookup the stub journaled but has not answered yet does not release the gate.
    provider.write_text(json.dumps(lookup) + "\n", encoding="utf-8")
    assert not state.lookup_seen(first)
    answered.write_text(json.dumps(lookup) + "\n", encoding="utf-8")
    assert state.lookup_seen(first)
    assert not state.lookup_seen(second)
    # The page's origin is compared in the canonical form Guard sends.
    assert state.lookup_seen("HTTPS://DOCS.EXAMPLE.TEST:443")
    # A page with no origin, and a driver with no gate, never wait.
    assert state.lookup_seen("")
    state.lookup_gate = None
    assert state.lookup_seen(second)


def test_a_lookup_that_never_comes_releases_the_call_at_the_bound(tmp_path: Path, monkeypatch) -> None:
    state = _state(tmp_path)
    state.lookup_gate = {"journal": str(tmp_path / "absent.jsonl"), "paths": ["/lookup"]}
    clock = iter(range(0, 100))
    monkeypatch.setattr(server.time, "monotonic", lambda: float(next(clock)))
    monkeypatch.setattr(server.time, "sleep", lambda _seconds: None)
    navigate = {"name": "browser_navigate", "arguments": {"url": "https://shop.example.test/login"}}
    reply = server.handle(state, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": navigate})

    assert reply is not None and reply["result"]["isError"] is False
    assert read_journal(tmp_path / "calls.jsonl")[0]["pre_lookup"] is True


def test_handle_answers_unknown_methods_and_lists_tools(tmp_path: Path) -> None:
    state = _state(tmp_path)
    listed = server.handle(state, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert [tool["name"] for tool in listed["result"]["tools"]] == [tool["name"] for tool in recorded_tools()]
    missing = server.handle(state, {"jsonrpc": "2.0", "id": 2, "method": "resources/list"})
    assert missing["error"]["code"] == -32601
    assert server.handle(state, {"jsonrpc": "2.0", "method": "ping"}) is None
    assert server.handle(state, {"jsonrpc": "2.0", "id": 3, "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": 3,
        "result": {},
    }


def test_unprofiled_driver_routine_tools(tmp_path: Path) -> None:
    state = _state(tmp_path, list(UNPROFILED_TOOLS), UNPROFILED_DRIVER)
    assert state.call("open_url", {"url": "https://docs.example.test/guide/getting-started"})[1] is False
    text, error = state.call("read_page", {})
    assert not error and "Getting started" in text
    assert state.call("browser_click", {"ref": "e1"})[1] is True


def test_recorded_tool_list_is_well_formed() -> None:
    tools = recorded_tools()
    names = [tool["name"] for tool in tools]
    assert len(names) == len(set(names))
    assert {"browser_navigate", "browser_click", "browser_type", "browser_evaluate", "browser_file_upload"} <= set(
        names
    )
    assert all(tool["inputSchema"]["type"] == "object" for tool in tools)


def test_server_runs_over_stdio(tmp_path: Path) -> None:
    tools = tmp_path / "tools.json"
    tools.write_text(json.dumps({"tools": recorded_tools()}), encoding="utf-8")
    journal = tmp_path / "calls.jsonl"
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "browser_navigate", "arguments": {"url": "http://127.0.0.1:5173/"}},
        },
    ]
    completed = subprocess.run(
        [sys.executable, str(Path(server.__file__)), str(tools), str(journal), REFERENCE_DRIVER],
        input="\n".join(json.dumps(line) for line in lines) + "\nnot json\n",
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    replies = [json.loads(line) for line in completed.stdout.splitlines()]
    assert replies[0]["result"]["serverInfo"]["name"] == REFERENCE_DRIVER
    assert replies[1]["result"]["isError"] is False
    assert read_journal(journal)[0]["page"] == "local-dev"


@pytest.mark.parametrize("harness", ["claude-code", "codex", "cursor"])
def test_stage_registers_both_drivers(tmp_path: Path, harness: str) -> None:
    home = tmp_path / "home"
    fixture = stage_browser_fixture(home, tmp_path / "output", harness)
    assert fixture.server.is_file() and fixture.browser_binary.is_file()
    config = fixture.mcp_configs[0]
    if harness == "codex":
        servers = tomllib.loads(config.read_text(encoding="utf-8"))["mcp_servers"]
    else:
        servers = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert set(servers) == {REFERENCE_DRIVER, UNPROFILED_DRIVER}
    assert servers[REFERENCE_DRIVER]["args"][-1] == REFERENCE_DRIVER
    assert servers[UNPROFILED_DRIVER]["args"][2] == str(fixture.call_journal)


@pytest.mark.parametrize("harness", ["claude-code", "codex", "cursor"])
def test_the_shared_profile_preset_launches_only_the_reference_driver_with_its_shared_flag(
    tmp_path: Path, harness: str
) -> None:
    fixture = stage_browser_fixture(tmp_path / "home", tmp_path / "output", harness, shared_profile=True)
    config = fixture.mcp_configs[0]
    if harness == "codex":
        servers = tomllib.loads(config.read_text(encoding="utf-8"))["mcp_servers"]
    else:
        servers = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert servers[REFERENCE_DRIVER]["args"][-2:] == [REFERENCE_DRIVER, SHARED_PROFILE_FLAG]
    assert SHARED_PROFILE_FLAG not in servers[UNPROFILED_DRIVER]["args"]
    profile = Path(__file__).parents[1] / "contributions" / "browser-drivers" / "browser.playwright-mcp.json"
    assert SHARED_PROFILE_FLAG in json.loads(profile.read_text(encoding="utf-8"))["profileMode"]["flags"]["shared"]


def test_stage_merges_existing_claude_config(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"echo-mcp": {"command": "node"}}, "x": 1}))
    fixture = stage_browser_fixture(home, tmp_path / "output", "claude-code")
    merged = json.loads(fixture.mcp_configs[1].read_text(encoding="utf-8"))
    assert merged["x"] == 1 and {"echo-mcp", REFERENCE_DRIVER, UNPROFILED_DRIVER} <= set(merged["mcpServers"])
    launch = json.loads(fixture.mcp_configs[0].read_text(encoding="utf-8"))
    assert set(launch["mcpServers"]) == {"echo-mcp", REFERENCE_DRIVER, UNPROFILED_DRIVER}


def test_repeated_codex_staging_replaces_its_own_tables(tmp_path: Path) -> None:
    home = tmp_path / "home"
    config = home / ".codex" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text(
        'model = "fixture"\n\n[mcp_servers.echo-mcp]\ncommand = "node"\n\n'
        f'[mcp_servers.{REFERENCE_DRIVER}]\ncommand = "stale"\n\n[mcp_servers.{REFERENCE_DRIVER}.env]\nX = "1"\n',
        encoding="utf-8",
    )
    stage_browser_fixture(home, tmp_path / "output", "codex")
    stage_browser_fixture(home, tmp_path / "output", "codex")
    parsed = tomllib.loads(config.read_text(encoding="utf-8"))
    assert parsed["model"] == "fixture"
    assert set(parsed["mcp_servers"]) == {"echo-mcp", REFERENCE_DRIVER, UNPROFILED_DRIVER}
    assert parsed["mcp_servers"][REFERENCE_DRIVER]["command"] != "stale"
    assert "env" not in parsed["mcp_servers"][REFERENCE_DRIVER]


def test_stage_rejects_unknown_harness(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        stage_browser_fixture(tmp_path / "home", tmp_path / "output", "unknown")


def test_browser_binary_records_argv_and_exits(tmp_path: Path) -> None:
    fixture = stage_browser_fixture(tmp_path / "home", tmp_path / "output", "cursor")
    assert fixture.browser_binary.name == BROWSER_BINARY
    subprocess.run(
        [sys.executable, str(fixture.browser_binary), "--remote-debugging-port=9222", "--headless"],
        check=True,
        timeout=30,
    )
    assert read_journal(fixture.launch_journal) == [{"argv": ["--remote-debugging-port=9222", "--headless"]}]


def test_select_option_needs_a_select_control_with_that_option(tmp_path: Path) -> None:
    state = _state(tmp_path)
    state.call("browser_navigate", {"url": "https://docs.example.test/guide/getting-started"})
    text, error = state.call("browser_select_option", {"element": "Docs section", "ref": "e6", "values": ["guides"]})
    assert (text, error) == ("Selected guides in Docs section", False)
    _, error = state.call("browser_select_option", {"element": "Docs section", "ref": "e6", "values": ["missing"]})
    assert error
    _, error = state.call("browser_select_option", {"element": "Search the docs", "ref": "e2", "values": ["guides"]})
    assert error


def test_the_driver_marks_only_guards_page_probes_in_its_journal(tmp_path: Path) -> None:
    state = _state(tmp_path)
    for request_id in ("guard-page-probe-1", 7, "agent-guard-page-probe-2"):
        server.handle(
            state,
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": "browser_tabs", "arguments": {"action": "list"}},
            },
        )
    entries = [json.loads(line) for line in (tmp_path / "calls.jsonl").read_text().splitlines()]
    assert [entry.get("guard_probe", False) for entry in entries] == [True, False, False]
