"""Preserve the passive Cloud status output while reading one fleet snapshot."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli.cloud_status import build_cloud_status_payload
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.store_fleet_posture_state import StoreFleetPostureStateMixin

_NOW = "2026-09-27T12:00:00+00:00"
_SNAPSHOT: dict[str, object] = {
    "sentAt": _NOW,
    "mode": "full",
    "inventoryDigest": "example-digest",
    "inventoryItemsTracked": 1,
    "payloadBytes": 42,
    "items": {"example-item": "do-not-project"},
    "tools": {"pi": True, "codex": "protected"},
    "summary": {"client": {"version": "0.1.0"}, "policy": {"status": "active", "appliedBundleVersion": 7}},
}
_PROJECTED: dict[str, object] = {
    "sent_at": _NOW,
    "inventory_mode": "full",
    "inventory_digest": "example-digest",
    "inventory_items_tracked": 1,
    "payload_bytes": 42,
    "client_version": "0.1.0",
    "tools": _SNAPSHOT["tools"],
    "policy_status": "active",
    "policy_bundle_version": 7,
}
_PUBLIC_LAST_SENT = {**_PROJECTED, "tools": {"codex": "protected", "pi": "True"}}


class _RecordingStore(StoreFleetPostureStateMixin):
    def __init__(self, *, legacy: bool) -> None:
        self.legacy = legacy
        self.calls: list[tuple[str, Mapping[str, object]]] = []

    def _native_store_call(
        self, method: str, args: Mapping[str, object], *, busy_timeout_seconds: float | None = None
    ) -> dict[str, object]:
        self.calls.append((method, args))
        accepted = {"last_sent": _SNAPSHOT} if self.legacy else {"last_sent_status": _PROJECTED}
        return {"opted_out": True, "full_inventory_requested": True, **accepted}

    def cloud_status_rows(self) -> SimpleNamespace:
        return SimpleNamespace(last_sync_at=_NOW)


@pytest.mark.parametrize("legacy", [False, True])
def test_passive_status_uses_one_fleet_read_with_identical_legacy_output(legacy: bool) -> None:
    recorder = _RecordingStore(legacy=legacy)
    payload = build_cloud_status_payload(
        cast(GuardStore, cast(object, recorder)),
        guard_config=None,
        now=_NOW,
        fetch_cloud=False,
    )
    assert recorder.calls == [("fleet_posture_state", {"status_projection": True})]
    assert payload == {
        "generated_at": _NOW,
        "last_sync_at": _NOW,
        "fleet_posture": {
            "reporting": "minimal",
            "managed": False,
            "opt_out_ignored": False,
            "full_inventory_requested": True,
            "last_sent": _PUBLIC_LAST_SENT,
        },
    }


def test_offline_cloud_status_projects_the_accepted_snapshot_in_json_and_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home)
    store.set_fleet_posture_reporting(enabled=False, now=_NOW)
    store.request_full_fleet_inventory(source="example", now=_NOW)
    store.commit_fleet_posture_sent(next_state=_SNAPSHOT, advanced_inventory=False, now=_NOW)
    assert store.fleet_posture_state(status_projection=True)["last_sent_status"] == _PROJECTED
    args = [
        "guard",
        "cloud",
        "status",
        "--offline",
        "--home",
        str(tmp_path / "home"),
        "--guard-home",
        str(guard_home),
        "--workspace",
        str(tmp_path / "workspace"),
    ]
    assert main([*args, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    posture = payload["fleet_posture"]
    assert posture["reporting"] == "minimal"
    assert posture["full_inventory_requested"] is True
    assert posture["last_sent"] == _PUBLIC_LAST_SENT
    assert "cloud_sees" not in payload

    assert main(args) == 0
    output = capsys.readouterr().out
    assert "Fleet posture reporting: minimal" in output
    assert "Full inventory: queued for the next sync" in output
    assert "do-not-project" not in output
    assert output.index("codex: protected") < output.index("pi: True")
    assert store.fleet_posture_state()["last_sent"] == _SNAPSHOT
    assert store.set_fleet_posture_reporting(enabled=True, now=_NOW)["enabled"] is True
