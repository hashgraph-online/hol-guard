"""Installed Agent Plugins conformance uses one selected, request-bound report."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any
from unittest.mock import patch
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.checks import agent_plugins
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.plugin_kit import cli


def assert_installed_agent_plugins(
    kind: str, root: Path, monkeypatch: pytest.MonkeyPatch, wheel: Path, binary: Path
) -> None:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for name in (
            "checks/agent_plugins.py",
            "guard/plugin_kit/cli.py",
            "guard/plugin_kit/native_transport.py",
        ):
            assert (package / name).read_bytes() == archive.read(f"codex_plugin_scanner/{name}")
    status = native_runtime_status()
    assert status.identity and status.identity.path.resolve() == binary
    assert status.capabilities
    selected = cli.SCANNER_PROJECTION_FEATURE in status.capabilities.features
    assert selected == (kind == "current")
    real = cli.kit_request
    for version, spec in (("1.0", cli.AGENT_PLUGINS_SPEC), ("1.1", cli.AGENT_PLUGINS_SPEC_1_1)):
        schema = f"https://agent-plugins.org/schemas/{version}.0/plugin.schema.json"
        (root / "plugin.json").write_text(
            json.dumps({"$schema": schema, "name": "synthetic-marker-plugin"}), encoding="utf-8"
        )
        if version == "1.1":
            (root / "hooks.json").write_text(
                json.dumps(
                    {
                        "$schema": "https://agent-plugins.org/schemas/1.1.0/hooks.schema.json",
                        "hooks": {
                            "SessionStart": [{"command": "synthetic-marker-host"}],
                            "PreToolUse": [{"command": "synthetic-marker-tool"}],
                        },
                    }
                ),
                encoding="utf-8",
            )
        try:
            raw = real({"command": "conformance", "root": str(root), "spec": spec})
        except cli.PluginKitNativeError:
            assert not selected
            raw = {}
        expected = agent_plugins._previous_conformance(raw, 7, spec, version)
        calls: list[bool] = []

        def observed(request: cli.ScannerConformanceRequest, calls: list[bool] = calls) -> dict[str, Any]:
            assert isinstance(request, cli.ScannerConformanceRequest)
            try:
                answer = real(request)
            except cli.PluginKitNativeError:
                calls.append(request.projection_selected)
                raise
            calls.append(request.projection_selected)
            if selected:
                assert answer["request_sha256"] == request.projection_digest
                assert answer["package_index"] == 7
                assert set(answer) == {
                    "schema",
                    "package_index",
                    "spec",
                    "state",
                    "diagnostics",
                    "metadata",
                    "request_sha256",
                }
                assert "synthetic-marker" not in json.dumps(answer)
                assert str(root) not in json.dumps(answer)
            return answer

        with monkeypatch.context() as local:
            local.setattr(cli, "kit_request", observed)
            if selected:
                with patch.object(
                    agent_plugins, "_previous_conformance", side_effect=AssertionError("legacy scorer ran")
                ):
                    actual = agent_plugins.check_agent_plugins(root, 7, schema)
                assert expected[0].passed and expected[0].completed
                if version == "1.1":
                    assert expected[1].metadata["valid_hook_handlers"] == "2"
            else:
                actual = agent_plugins.check_agent_plugins(root, 7, schema)
            assert json.dumps([asdict(row) for row in actual]) == json.dumps([asdict(row) for row in expected])
        assert calls == [selected]
