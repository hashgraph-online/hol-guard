"""Wire compatibility for Codex hook command syntax."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_runner_authority as module
from codex_plugin_scanner.guard.native_runner_authority import native_runner_authority


@pytest.mark.parametrize(("target", "windows"), [("x86_64-windows", True), ("aarch64-macos", False)])
@pytest.mark.parametrize(
    ("kind", "op"),
    [
        ("codex_hook_owners", "binds"),
        ("transition_files", "publication_observe"),
        ("transition_files", "publication_apply"),
    ],
)
def test_hook_host_platform_is_forwarded_for_older_residents(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, target: str, windows: bool, kind: str, op: str
) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=object(),
        manifest=None,
        capabilities=SimpleNamespace(target=target, features=()),
    )
    monkeypatch.setattr(module, "_native_runtime_status_memo", lambda: status)
    requests: list[dict[str, Any]] = []

    def call(_contract: object, request: dict[str, Any], **_kwargs: Any) -> SimpleNamespace:
        requests.append(request["args"])
        return SimpleNamespace(payload=dict)

    monkeypatch.setattr(module, "bound_resident_call", call)
    native_runner_authority(kind, {"op": op, "long_paths": {}}, tmp_path)
    if op == "publication_apply":
        assert "windows" not in requests[0]
    else:
        assert requests[0]["windows"] is windows
    native_runner_authority(kind, {"op": op, "windows": not windows}, tmp_path)
    assert requests[1]["windows"] is not windows
