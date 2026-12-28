"""Synthetic internal terminal-inspection handoff, without native launch or store access."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import extension_control_host, native_pretool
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


@pytest.mark.parametrize("failure", ["value-error", "non-utf8-path"])
def test_valid_inspection_evaluator_failure_is_not_invalid_input(monkeypatch, tmp_path: Path, failure: str) -> None:
    home = tmp_path / "guard"
    store = SimpleNamespace(guard_home=home)
    registry = SimpleNamespace(catalog_digest="synthetic-catalog")
    snapshot = SimpleNamespace(catalog_digest="synthetic-catalog", authority_failure=None)
    api = object.__new__(ExtensionControlApiService)
    monkeypatch.setattr(api, "_store", store, raising=False)
    monkeypatch.setattr(api, "recommendation_inputs", lambda: (registry, snapshot))
    host = object.__new__(extension_control_host.ExtensionControlHost)
    host.api = api
    monkeypatch.setattr(extension_control_host, "host_for", lambda asked: host)
    calls = []
    inspected_home = tmp_path

    def forbidden(*args, **kwargs):
        pytest.fail("an unencodable or failed inspection must not dispatch or re-evaluate")

    monkeypatch.setattr(native_pretool, "native_resident_client_request", forbidden)
    if failure == "non-utf8-path":
        if sys.platform != "linux":
            pytest.skip("the byte-name symlink fixture uses Linux filesystem semantics")
        # The public path is valid UTF-8 and absolute; its resolved directory
        # has a byte name that cannot be encoded by the actual native pretool
        # request. No evaluator is launched; the status is an inert witness.
        target = tmp_path / os.fsdecode(b"synthetic-\xff")
        target.mkdir()
        inspected_home = tmp_path / "synthetic-home"
        inspected_home.symlink_to(target, target_is_directory=True)
        assert inspected_home.resolve() == target.resolve()
        with pytest.raises(UnicodeEncodeError):
            str(inspected_home.resolve()).encode("utf-8")

        def status():
            calls.append("pretool")
            return SimpleNamespace(
                available=True,
                compatible=True,
                identity=SimpleNamespace(path=tmp_path / "not-executed"),
                capabilities=SimpleNamespace(features=(native_pretool._PRETOOL_AUTHORITY_FEATURE,)),
            )

        monkeypatch.setattr(native_pretool, "native_runtime_status", status)
    else:

        def failed(command, **kwargs):
            calls.append(command)
            raise ValueError("synthetic downstream evaluator failure")

        monkeypatch.setattr(command_inspection, "review_command_native", failed)
    monkeypatch.setattr(command_inspection, "extract_sensitive_tool_action_request", forbidden)

    payload = {"command": "echo ok", "cwd": str(tmp_path), "home_dir": str(inspected_home)}
    args = {"method": "POST", "path": "/v1/extension-controls/inspect", "payload": payload}
    legacy = extension_control_host.extension_control(store, args)
    assert legacy == {
        "status": 200,
        "body": command_inspection.unavailable_command_inspection("echo ok", native_evaluation_failed=True),
        "no_store": True,
    }
    assert len(calls) == 1
    body = legacy["body"]
    assert body["status"] == "native_unavailable" and body["minimum_action"] == "block"
    assert body["command_model"] is None
    assert body["readiness"]["state"] == "failed" and body["readiness"]["safe_verdict"] is False

    marked = extension_control_host.extension_control(store, {**args, terminal.OFFER_FIELD: terminal.VERSION})
    expected = terminal.capture(terminal.VERSION, lambda: terminal.unavailable_facts("echo ok", failed=True))
    assert expected is not None
    assert marked == {"status": 200, terminal.REPLY_FIELD: expected.wire, "no_store": True}
    assert len(calls) == 2

    invalid = extension_control_host.extension_control(store, {**args, "payload": {**payload, "command": " "}})
    assert invalid["status"] == 400 and invalid["body"] == {"error": "invalid_inspection_command"}
    assert len(calls) == 2
    with pytest.raises(ValueError, match="Command text cannot be empty"):
        command_inspection.inspect_command(" ")
