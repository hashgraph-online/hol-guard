"""``hol-guard mcp list``, status and doctor read the connector store Protect reads."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli.inventory_list_commands import mcp_list_payload
from codex_plugin_scanner.guard.cli.render_connectors import connector_setup_line
from codex_plugin_scanner.guard.local_clis.local_cli_api import LocalCliApiService
from codex_plugin_scanner.guard.mcp_discovery_client import (
    discover_remote_mcp_servers,
    persist_discovered_harness_mcp_servers,
)
from codex_plugin_scanner.guard.models import GuardArtifact, HarnessDetection
from codex_plugin_scanner.guard.runtime.connector_setup_items import connector_setup_href, connector_setup_status
from codex_plugin_scanner.guard.store import GuardStore
from tests.python_oracles.observed_mcp_tools import observed_mcp_tool

pytestmark = [pytest.mark.usefixtures("native_hook_force")]

# A day before the run. `mcp list` ages out an observed server after 30 days,
# so a fixed date makes these tests fail a month after it was written.
_NOW = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    rc = main(["guard", *argv])
    return rc, capsys.readouterr().out


def _observe(store: GuardStore, harness: str, server: str) -> str:
    tool = observed_mcp_tool(harness, f"mcp__{server}__read")
    assert tool is not None
    identity = tool.server_identity
    return store.ensure_local_mcp_observation(
        tool.identity,
        seen_at=_NOW,
        server_identity_hash=identity.identity_hash,
        server_command=identity.command,
        server_args_hash=identity.args_hash,
        source_label="Codex · observed tools",
    )


def _set_state(store: GuardStore, harness: str, server: str, state: str) -> None:
    tool = observed_mcp_tool(harness, f"mcp__{server}__read")
    assert tool is not None
    store.upsert_local_cli_grant(
        identity=tool.identity,
        state=state,
        expected_revision=store.read_local_cli_revision(),
        updated_at=_NOW,
    )


def _remote_detection(harness: str, name: str, url: str) -> HarnessDetection:
    return HarnessDetection(
        harness=harness,
        installed=True,
        command_available=True,
        config_paths=(),
        artifacts=(
            GuardArtifact(
                artifact_id=f"{harness}:global:mcp_server:{name}",
                name=name,
                harness=harness,
                artifact_type="mcp_server",
                source_scope="global",
                config_path="/home/user/.config/harness.json",
                url=url,
                transport="http",
            ),
        ),
    )


def test_a_server_name_is_read_as_the_namespace_its_calls_carry(tmp_path: Path) -> None:
    detections = (
        _remote_detection("claude-code", "echo mcp", "https://mcp.example.test/mcp"),
        _remote_detection("codex", "codex_apps", "https://mcp.example.test/apps"),
    )

    remote = discover_remote_mcp_servers(home_dir=tmp_path, guard_home=tmp_path / "home", detections=detections)

    assert [server.tool.namespace for server in remote] == ["mcp__echo_mcp__"]


def test_configured_remote_server_shares_the_record_its_tool_calls_use(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "home")
    observed = _observe(store, "codex", "echo-mcp")
    remote = discover_remote_mcp_servers(
        home_dir=tmp_path,
        guard_home=tmp_path / "home",
        detections=(_remote_detection("codex", "echo-mcp", "https://mcp.example.test/mcp?token=abc"),),
    )
    assert len(remote) == 1

    labels = persist_discovered_harness_mcp_servers(store, (), seen_at=_NOW, remote=remote)

    assert list(labels) == [observed]
    items = [item for item in store.list_local_cli_items() if item["surface"] == "mcp"]
    assert len(items) == 1
    assert items[0]["remote_origin"] == "https://mcp.example.test/mcp"
    assert items[0]["declared_sources"] == ["codex:remote"]
    assert items[0]["source_label"] == "Codex · configured server"
    assert "token" not in json.dumps(items)


def test_declared_sources_merge_without_duplicates(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "home")
    detection = _remote_detection("codex", "echo-mcp", "https://mcp.example.test/mcp")
    remote = discover_remote_mcp_servers(home_dir=tmp_path, guard_home=tmp_path / "home", detections=(detection,))

    persist_discovered_harness_mcp_servers(store, (), seen_at=_NOW, remote=remote)
    persist_discovered_harness_mcp_servers(store, (), seen_at=_NOW, remote=remote)

    (item,) = [item for item in store.list_local_cli_items() if item["surface"] == "mcp"]
    assert item["declared_sources"] == ["codex:remote"]


def test_mcp_list_groups_connectors_by_what_they_need(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "home"
    store = GuardStore(home)
    for server in ("alpha", "bravo", "charlie"):
        _observe(store, "codex", server)
    _set_state(store, "codex", "bravo", "blocked")
    _set_state(store, "codex", "charlie", "allowed")

    rc, out = _run(capsys, "mcp", "list", "--home", str(home), "--json")
    payload = json.loads(out)

    assert rc == 0
    assert payload["kind"] == "mcp"
    assert [(item["name"], item["status"]) for item in payload["items"]] == [
        ("alpha", "needs_setup"),
        ("charlie", "allowed"),
        ("bravo", "blocked"),
    ]
    assert payload["counts"] == {"needs_setup": 1, "allowed": 1, "blocked": 1}
    # No local dashboard is running for this home, so there is no link to print.
    assert payload["protect_url"] is None
    assert all(item["setup_url"] is None for item in payload["items"])

    rc, out = _run(capsys, "mcp", "list", "--home", str(home))
    assert rc == 0
    assert "1 needing setup" in out
    assert "local Guard inventory" not in out
    assert "hol-guard dashboard" in out


def test_mcp_list_matches_the_protect_list(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "home")
    _observe(store, "codex", "alpha")
    _observe(store, "claude-code", "bravo")
    _set_state(store, "codex", "alpha", "allowed")

    protect = [
        item["cli_id"]
        for item in LocalCliApiService(store=store)._listed_public_items()
        if item["surface"] == "mcp" and (item["state"] != "unset" or item["suggestable"])
    ]
    listed = [item["cli_id"] for item in mcp_list_payload(store, generated_at=_NOW, dashboard_url=None)["items"]]

    assert sorted(listed) == sorted(protect)
    assert len(listed) == 2


def test_setup_links_point_at_the_protect_page(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "home")
    cli_id = _observe(store, "codex", "alpha")

    payload = mcp_list_payload(store, generated_at=_NOW, dashboard_url="http://127.0.0.1:4781/")

    assert payload["protect_url"] == "http://127.0.0.1:4781/extensions"
    assert payload["items"][0]["setup_url"] == f"http://127.0.0.1:4781/extensions/local-cli/{cli_id}"
    assert connector_setup_href(None, cli_id) is None


def test_status_line_counts_connectors_needing_setup(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "home")
    _observe(store, "codex", "alpha")
    _observe(store, "codex", "bravo")

    status = connector_setup_status(store, "http://127.0.0.1:4781")

    assert status == {
        "needing_setup": 2,
        "mcp_servers": 2,
        "local_clis": 0,
        "url": "http://127.0.0.1:4781/extensions",
    }
    assert connector_setup_line(status) == (
        "Connectors needing setup: 2 (2 MCP servers, 0 local CLIs) → http://127.0.0.1:4781/extensions"
    )
    assert connector_setup_line({**status, "url": None}).endswith("→ hol-guard dashboard")
    assert connector_setup_line({**status, "needing_setup": 0}) is None
    assert connector_setup_line(None) is None


@pytest.mark.parametrize("answer", [{}, {"rows": [{"cli_id": "x"}]}, {"rows": [{"declared_sources": 1}]}])
def test_status_line_is_dropped_when_the_runtime_cannot_list_connectors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: dict[str, object]
) -> None:
    from codex_plugin_scanner.guard import native_runner_authority as authority

    store = GuardStore(tmp_path / "home")
    _observe(store, "codex", "alpha")
    monkeypatch.setattr(authority, "native_runner_authority", lambda *_args, **_kwargs: answer)

    assert connector_setup_status(store, None) is None


def test_the_setup_check_receives_only_the_fields_it_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_runner_authority as authority

    store = GuardStore(tmp_path / "home")
    _observe(store, "codex", "alpha")
    sent: list[dict[str, object]] = []

    def answer(_kind: str, request: dict[str, object], **_kwargs: object) -> dict[str, object]:
        sent.extend(cast("list[dict[str, object]]", request["items"]))
        return {"rows": []}

    monkeypatch.setattr(authority, "native_runner_authority", answer)

    assert connector_setup_status(store, None) == {"needing_setup": 0, "mcp_servers": 0, "local_clis": 0, "url": None}
    allowed = {"cli_id", "display_name", "name", "surface", "state", "suggestable", "stale", "source_label"}
    allowed |= {"remote_origin", "declared_sources", "mcp_catalog"}
    assert sent
    assert all(set(item) <= allowed for item in sent)


def test_status_json_carries_the_connector_count(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "home"
    _observe(GuardStore(home), "codex", "alpha")

    rc, out = _run(capsys, "status", "--home", str(home), "--json")

    assert rc == 0
    assert json.loads(out)["connector_setup"]["mcp_servers"] == 1


def test_mcp_list_shows_markup_in_names_literally(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "home"
    store = GuardStore(home)
    cli_id = _observe(store, "codex", "alpha")
    with store._connect() as connection:
        connection.execute("update local_cli_observation set name = ? where cli_id = ?", ("[bold]loud[/bold]", cli_id))

    rc, out = _run(capsys, "mcp", "list", "--home", str(home))

    assert rc == 0
    assert "[bold" in out


def _declare_remote(
    store: GuardStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *servers: HarnessDetection
) -> None:
    from codex_plugin_scanner.guard import mcp_discovery_client as harness_mcp_discovery

    # `mcp list` scans the configs again; this one is what the scan finds.
    monkeypatch.setattr(harness_mcp_discovery, "_safe_detections", lambda *_args: list(servers))
    detection = _remote_detection("codex", "echo-mcp", "https://mcp.example.test/mcp")
    remote = discover_remote_mcp_servers(home_dir=tmp_path, guard_home=store.guard_home, detections=(detection,))
    persist_discovered_harness_mcp_servers(store, (), seen_at=_NOW, remote=remote)


def test_mcp_list_json_keeps_the_configs_that_declare_a_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    store = GuardStore(home)
    _observe(store, "codex", "echo-mcp")
    detection = _remote_detection("codex", "echo-mcp", "https://mcp.example.test/mcp")
    _declare_remote(store, tmp_path, monkeypatch, detection)
    _observe(store, "codex", "echo-mcp")

    rc, out = _run(capsys, "mcp", "list", "--home", str(home), "--json")

    assert rc == 0
    (item,) = json.loads(out)["items"]
    assert item["declared_sources"] == ["codex:remote"]
    assert item["remote_origin"] == "https://mcp.example.test/mcp"


def test_mcp_list_json_forgets_a_server_removed_from_its_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    store = GuardStore(home)
    cli_id = _observe(store, "codex", "echo-mcp")
    other = _remote_detection("codex", "other-mcp", "https://other.example.test/mcp")
    _declare_remote(store, tmp_path, monkeypatch, other)

    rc, out = _run(capsys, "mcp", "list", "--home", str(home), "--json")

    assert rc == 0
    items = {item["cli_id"]: item for item in json.loads(out)["items"]}
    # The record and its history stay; the stale declaration and origin go.
    assert items[cli_id]["declared_sources"] == []
    assert items[cli_id]["remote_origin"] is None


def test_mcp_list_names_the_endpoint_of_a_remote_server_first_seen_through_its_calls(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    store = GuardStore(home)
    _observe(store, "zcode", "echo-mcp")
    config = home / ".zcode" / "cli" / "config.json"
    config.parent.mkdir(parents=True)
    config.write_text(
        json.dumps({"mcp": {"servers": {"echo-mcp": {"type": "http", "url": "https://mcp.example.test/mcp"}}}}),
        encoding="utf-8",
    )

    rc, out = _run(capsys, "mcp", "list", "--home", str(home), "--json")

    assert rc == 0
    (item,) = json.loads(out)["items"]
    assert item["remote_origin"] == "https://mcp.example.test/mcp"
    assert item["declared_sources"] == ["zcode:remote"]


def test_mcp_list_records_no_stdio_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A stdio observation can carry a legacy denial into a new grant; listing must not.
    from codex_plugin_scanner.guard import mcp_discovery_client as harness_mcp_discovery

    def no_stdio(_detections: object) -> list[object]:
        raise AssertionError("mcp list recorded a stdio server")

    monkeypatch.setattr(harness_mcp_discovery, "_stdio_servers", no_stdio)

    rc, _out = _run(capsys, "mcp", "list", "--home", str(tmp_path / "home"), "--json")

    assert rc == 0


def test_native_mcp_report_matches_legacy_rows_from_one_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codex_plugin_scanner.guard import native_runner_authority as authority
    from codex_plugin_scanner.guard.cli import inventory_list_commands as listing
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("connector-mcp-report-v1"):
        pytest.skip("the matching MCP report runtime is not installed")

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    store = GuardStore(tmp_path / "home")
    for server, state in (("charlie", "allowed"), ("bravo", "blocked"), ("alpha", "allowed")):
        _observe(store, "codex", server)
        _set_state(store, "codex", server, state)
    _observe(store, "codex", "delta")
    url = "http://127.0.0.1:4781/"
    real_authority = authority.native_runner_authority
    calls: list[str] = []

    def prior(kind: str, args: Mapping[str, object], guard_home: Path | None = None) -> dict[str, object]:
        calls.append(kind)
        if kind == "connector_mcp_report":
            raise authority.NativeRunnerAuthorityRefusalError("native_runner_authority_unknown_kind")
        return real_authority(kind, args, guard_home=guard_home)

    with monkeypatch.context() as old:
        old.setattr(authority, "native_runner_authority", prior)
        expected = listing.mcp_list_payload(store, generated_at=_NOW, dashboard_url=url)
    assert calls == ["connector_mcp_report", "connector_setup_rows"]

    def no_legacy(*_args: object, **_kwargs: object) -> dict[str, object]:
        pytest.fail("matching Rust runtime used the old MCP projection")

    monkeypatch.setattr(listing, "_legacy_mcp_list", no_legacy)
    assert json.dumps(listing.mcp_list_payload(store, generated_at=_NOW, dashboard_url=url)) == json.dumps(expected)
    revision = store.read_local_cli_revision()
    result, output = _run(capsys, "mcp", "list", "--home", str(store.guard_home), "--json")
    assert result == 0
    report = json.loads(output)
    assert report["counts"] == expected["counts"]
    assert [row["name"] for row in report["items"]] == ["delta", "alpha", "charlie", "bravo"]
    result, text = _run(capsys, "mcp", "list", "--home", str(store.guard_home))
    assert result == 0 and "1 needing setup" in text
    assert store.read_local_cli_revision() == revision


@pytest.mark.parametrize("limit", ["request", "response"])
def test_mcp_list_reuses_a_small_enough_capture_after_a_report_size_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], limit: str
) -> None:
    from dataclasses import replace

    from codex_plugin_scanner.guard import native_daemon_peer
    from codex_plugin_scanner.guard import native_runner_authority as authority
    from codex_plugin_scanner.guard.cli import inventory_list_commands as listing

    store = GuardStore(tmp_path / "home")
    _observe(store, "codex", "alpha")
    revision = store.read_local_cli_revision()
    # The command loads some modules as it runs. Load them now: one first
    # imported below would keep the patched call for every later test.
    for flags in ((), ("--json",)):
        _run(capsys, "mcp", "list", "--home", str(store.guard_home), *flags)
    url = "http://127.0.0.1:4781/" + ("x" * 4_096 if limit == "request" else "")
    monkeypatch.setattr(native_daemon_peer, "load_guard_daemon_endpoint_url", lambda _home: url)
    if limit == "request":
        limits = replace(authority._CALL, max_request_bytes=4_096)
        monkeypatch.setattr(authority, "_CALL", limits)
    captured: list[list[dict[str, object]]] = []
    actual_input = listing.connector_setup_input
    run_authority = authority.native_runner_authority
    received: list[tuple[str, object]] = []
    refusals: list[str] = []

    def collect(source: GuardStore) -> list[dict[str, object]]:
        captured.append(actual_input(source))
        return captured[-1]

    def call(
        kind: str, args: Mapping[str, object], guard_home: Path | None = None, **options: object
    ) -> dict[str, object]:
        received.append((kind, args["items"]))
        try:
            if kind == "connector_mcp_report" and limit == "response":
                raise authority.NativeRunnerAuthorityRefusalError("native_runner_authority_response_too_large")
            return run_authority(kind, args, guard_home=guard_home, **options)
        except authority.NativeRunnerAuthorityRefusalError as error:
            refusals.append(str(error))
            raise

    monkeypatch.setattr(listing, "connector_setup_input", collect)
    monkeypatch.setattr(authority, "native_runner_authority", call)
    for flags in ((), ("--json",)):
        rc, out = _run(capsys, "mcp", "list", "--home", str(store.guard_home), *flags)
        assert rc == 0
        assert "alpha" in out
        if flags:
            report = json.loads(out)
            assert report["protect_url"] == f"{url.rstrip('/')}/extensions"
            assert report["counts"] == {"needs_setup": 1, "allowed": 0, "blocked": 0}
    assert len(captured) == 2
    assert refusals == [f"native_runner_authority_{limit}_too_large"] * 2
    assert [kind for kind, _ in received] == ["connector_mcp_report", "connector_setup_rows"] * 2
    assert received[0][1] is received[1][1] is captured[0]
    assert received[2][1] is received[3][1] is captured[1]
    assert store.read_local_cli_revision() == revision
