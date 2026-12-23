"""Keep setup preview capability fallback request-bound and read-only."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.cli import native_install_preview as client
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_runner_authority import (
    NativeRunnerAuthorityError,
    NativeRunnerAuthorityRefusalError,
)


def _context(tmp_path: Path) -> HarnessContext:
    return HarnessContext(home_dir=tmp_path, guard_home=tmp_path / "guard", workspace_dir=tmp_path / "workspace")


def test_native_install_preview_keeps_host_display_facts_local(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    monkeypatch.setattr(client, "claude_settings_target", lambda _ctx: {"unavailable": True})
    monkeypatch.setattr(client, "cursor_local_action_payload", lambda **_: {"surface": "editor"})
    plans = [
        {
            "harness": "cursor",
            "action": "connect",
            "dry_run": True,
            "workspace": None,
            "steps": [],
            "contract": {},
            "cursor_action": None,
        },
        {
            "harness": "claude-code",
            "action": "connect",
            "dry_run": True,
            "workspace": None,
            "steps": [],
            "contract": {},
            "settings_target": None,
        },
    ]

    def authority(kind: str, fields: dict[str, object]) -> dict[str, object]:
        assert kind == "harness_setup_preview"
        assert fields == {
            "action": "connect",
            "dry_run": True,
            "auto_detected": True,
            "targets": ["cursor", "claude-code"],
        }
        return {"plan_json": json.dumps({"dry_run": True, "setup_plans": plans, "auto_detected": True})}

    monkeypatch.setattr(client, "native_runner_authority", authority)
    result = client.native_install_preview(
        "connect", ["cursor", "claude-code"], context, dry_run=True, auto_detected=True
    )
    assert result is not None
    for row, host_display in zip(result["setup_plans"], ("cursor_action", "settings_target"), strict=True):
        assert isinstance(row[host_display], dict)
        assert row["workspace"] == str(context.workspace_dir)
    assert not context.guard_home.exists()


@pytest.mark.parametrize(
    ("error", "can_use_legacy"),
    [
        (NativeRunnerAuthorityRefusalError("native_runner_authority_unknown_kind"), True),
        (NativeRunnerAuthorityRefusalError("native_runner_authority_invalid"), False),
        (NativeRunnerAuthorityError("native_runner_authority_unknown_kind"), False),
        (NativeRunnerAuthorityError("native_runner_authority_unavailable"), False),
    ],
)
def test_native_install_preview_does_not_downgrade_on_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: NativeRunnerAuthorityError, can_use_legacy: bool
) -> None:
    def authority(*_: object) -> None:
        raise error

    monkeypatch.setattr(client, "native_runner_authority", authority)
    context = _context(tmp_path)
    if can_use_legacy:
        assert client.native_install_preview("connect", ["codex"], context, dry_run=True) is None
    else:
        with pytest.raises(type(error)) as caught:
            client.native_install_preview("connect", ["codex"], context, dry_run=True)
        assert caught.value is error


def test_native_install_preview_rejects_a_malformed_selected_reply(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(client, "native_runner_authority", lambda *_: {"plan_json": '{"harness":"other","steps":[]}'})
    with pytest.raises(NativeRunnerAuthorityError, match="setup_preview_invalid"):
        client.native_install_preview("connect", ["codex"], _context(tmp_path), dry_run=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX filesystem surrogate escape")
def test_native_install_preview_does_not_need_to_encode_workspace(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    context = HarnessContext(
        home_dir=tmp_path, guard_home=tmp_path / "guard", workspace_dir=tmp_path / os.fsdecode(b"demo-\xff")
    )

    def authority(_kind: str, fields: dict[str, object]) -> dict[str, object]:
        assert "workspace" not in fields
        return {
            "plan_json": (
                '{"harness":"codex","action":"connect","dry_run":true,"contract":{},"steps":[],"workspace":null}'
            ),
        }

    monkeypatch.setattr(client, "native_runner_authority", authority)
    result = client.native_install_preview("connect", ["codex"], context, dry_run=True)
    assert result is not None
    assert result["workspace"] == str(context.workspace_dir)
