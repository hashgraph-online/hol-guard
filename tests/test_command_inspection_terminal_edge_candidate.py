"""Synthetic internal terminal-inspection handoff, without native launch or store access."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from codex_plugin_scanner.guard import extension_control_host
from codex_plugin_scanner.guard.extension_controls.extension_control_api import ExtensionControlApiService
from codex_plugin_scanner.guard.runtime import command_inspection
from codex_plugin_scanner.guard.runtime import command_inspection_terminal_wire as terminal


def test_private_inspection_offer_preserves_real_host_api_path(monkeypatch, tmp_path: Path) -> None:
    home = tmp_path / "guard"
    store = SimpleNamespace(guard_home=home)
    registry = SimpleNamespace(catalog_digest="synthetic-catalog")
    snapshot = SimpleNamespace(catalog_digest="synthetic-catalog")
    api = object.__new__(ExtensionControlApiService)
    monkeypatch.setattr(api, "_store", store, raising=False)
    reads = []
    calls = []

    def controls():
        reads.append("same-catalog")
        return registry, snapshot

    body = {"status": "native_unavailable", "minimum_action": "review"}

    def inspect(command, **kwargs):
        calls.append(("legacy", command, kwargs))
        return body

    def inspect_terminal(command, **kwargs):
        calls.append(("terminal", command, kwargs))
        return terminal.capture(terminal.VERSION, lambda: terminal.unavailable_facts(command))

    monkeypatch.setattr(api, "recommendation_inputs", controls)
    monkeypatch.setattr(command_inspection, "inspect_command", inspect)
    monkeypatch.setattr(command_inspection, "inspect_command_terminal", inspect_terminal)
    host = object.__new__(extension_control_host.ExtensionControlHost)
    host.api = api
    monkeypatch.setattr(extension_control_host, "host_for", lambda asked: host)
    path = "/v1/extension-controls/inspect"
    payload = {
        "command": " synthetic text ",
        "cwd": str(tmp_path),
        "home_dir": str(tmp_path),
        # Public payload cannot opt in to internal reply representation.
        terminal.OFFER_FIELD: terminal.VERSION,
    }
    args = {"method": "POST", "path": path, "payload": payload}
    for extra in ({}, {terminal.OFFER_FIELD: "unknown"}):
        result = extension_control_host.extension_control(store, {**args, **extra})
        assert result == {"status": 200, "body": body, "no_store": True}
    assert api.inspect_command(payload) == body
    result = extension_control_host.extension_control(store, {**args, terminal.OFFER_FIELD: terminal.VERSION})
    expected = terminal.capture(terminal.VERSION, lambda: terminal.unavailable_facts("synthetic text"))
    assert expected is not None
    assert result == {"status": 200, terminal.REPLY_FIELD: expected.wire, "no_store": True}
    assert [entry[0] for entry in calls] == ["legacy", "legacy", "legacy", "terminal"]
    assert reads == ["same-catalog"] * 4
    for _kind, command, kwargs in calls:
        assert command == "synthetic text"
        assert kwargs["guard_home"] == home
        assert kwargs["cwd"] == kwargs["home_dir"] == tmp_path
        assert kwargs["registry"] is registry and kwargs["extension_control_snapshot"] is snapshot
    assert calls[-1][2]["offer"] == terminal.VERSION
    # A supported worker can keep the old body for facts that cannot fit.
    monkeypatch.setattr(command_inspection, "inspect_command_terminal", lambda *a, **kw: body)
    assert extension_control_host.extension_control(store, {**args, terminal.OFFER_FIELD: terminal.VERSION}) == {
        "status": 200,
        "body": body,
        "no_store": True,
    }
    # Input failures still return the old HTTP error before any evaluation or
    # catalog read, even on the private-offer route.
    count = len(reads)
    bad = {**args, "payload": {**payload, "cwd": "relative"}, terminal.OFFER_FIELD: terminal.VERSION}
    result = extension_control_host.extension_control(store, bad)
    assert result["status"] == 400 and terminal.REPLY_FIELD not in result
    assert len(reads) == count
    # Another route cannot ask for terminal facts.
    monkeypatch.setattr(api, "test_command", lambda value: body)
    other = {**args, "path": "/v1/extension-controls/test", terminal.OFFER_FIELD: terminal.VERSION}
    assert extension_control_host.extension_control(store, other) == {
        "status": 200,
        "body": body,
        "no_store": True,
    }
