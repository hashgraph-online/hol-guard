"""Wire compatibility for Codex hook command syntax."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_runner_authority as module
from codex_plugin_scanner.guard.native_runner_authority import native_runner_authority


@pytest.mark.parametrize("current", [False, True])
@pytest.mark.parametrize(
    ("kind", "op"),
    [
        ("codex_hook_owners", "binds"),
        ("transition_files", "publication_observe"),
        ("transition_files", "publication_apply"),
    ],
)
def test_hook_host_platform_is_sent_only_to_older_peers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, current: bool, kind: str, op: str
) -> None:
    features = {module._HOOK_HOST_SYNTAX_FEATURE} if current else set()
    status = SimpleNamespace(capabilities=SimpleNamespace(features=features))
    monkeypatch.setattr(module, "_native_runtime_status_memo", lambda: status)
    requests: list[dict[str, Any]] = []

    def call(_contract: object, request: dict[str, Any], **_kwargs: Any) -> SimpleNamespace:
        requests.append(request["args"])
        return SimpleNamespace(payload=dict)

    monkeypatch.setattr(module, "bound_resident_call", call)
    native_runner_authority(kind, {"op": op, "long_paths": {}}, tmp_path)
    if current or op == "publication_apply":
        assert "windows" not in requests[0]
    else:
        assert requests[0]["windows"] is (os.name == "nt")
    native_runner_authority(kind, {"op": op, "windows": os.name != "nt"}, tmp_path)
    assert requests[1]["windows"] is (os.name != "nt")
