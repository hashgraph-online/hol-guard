"""Installed policy status must not need Python to compose its report."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import policy_delivery_status as status
from codex_plugin_scanner.guard.runtime import cloud_bundle_sync, runner
from codex_plugin_scanner.guard.store import GuardStore

_FIXTURE_URL = "https://guard.example/api/guard/receipts/sync"
_TIME = "2026-01-01T00:00:00Z"


@pytest.mark.usefixtures("native_approval_reuse_runtime")
@pytest.mark.parametrize("cloud_state", ["offline", "active", "signed_out", "unavailable"])
def test_public_status_native_and_legacy_are_identical(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, cloud_state: str
) -> None:
    home = tmp_path / "fixture-home"
    store = GuardStore(home)
    store.set_sync_payload("policy_bundle", {"bundleVersion": "7", "bundleHash": "ab" * 32}, _TIME)
    store.set_sync_payload("policy_bundle_ack", {"bundleVersion": "7", "status": "applied", "appliedAt": _TIME}, _TIME)
    monkeypatch.setattr(GuardStore, "get_device_metadata", lambda _store: {"installation_id": "fixture-device"})
    calls: list[str] = []

    def authorize(_store: GuardStore) -> dict[str, object]:
        if cloud_state == "offline":
            pytest.fail("Offline status must not resolve Cloud sign-in.")
        if cloud_state == "signed_out":
            raise runner.GuardSyncNotConfiguredError("fixture signed out")
        return {"sync_url": _FIXTURE_URL}

    def query(_auth: object, *, url: str, body: None, **_kwargs: object) -> dict[str, object]:
        assert body is None
        calls.append(url)
        if cloud_state == "unavailable":
            raise RuntimeError("fixture Cloud unavailable")
        return {
            "versionNumber": 8,
            "deviceCount": 600,
            "stateCounts": {"applied": 598, "pending": 2, "rejected": 0},
            "inactiveDeviceCount": 1,
            "devices": [
                {"id": " fixture-device ", "name": "😀" * 127 + " " + "extra", "state": "applied"},
                {"id": "fixture-alt", "name": "second", "state": "unknown", "reason": "  updating  "},
            ],
            "unrelated": {"fixture_debug": True},
        }

    monkeypatch.setattr(runner, "_resolve_guard_sync_auth_context", authorize)
    monkeypatch.setattr(cloud_bundle_sync, "cloud_json_request", query)
    argv = ["guard", "policy", "status", "--home", str(home)]
    if cloud_state == "offline":
        argv.append("--offline")

    def run() -> tuple[dict[str, object], str]:
        assert main([*argv, "--format", "json"]) == 0
        payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
        assert main(argv) == 0
        return payload, capsys.readouterr().out

    runtime = status._native_runtime_status_memo()
    assert runtime.capabilities is not None and status.FEATURE in runtime.capabilities.features

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("The matching runtime must compose and render policy status.")

    with monkeypatch.context() as current:
        current.setattr(status, "policy_status_payload", no_legacy)
        current.setattr(status.legacy, "project_local", no_legacy)
        current.setattr(status.legacy, "project_delivery", no_legacy)
        payload, text = run()
    expected_call_count = 2 if cloud_state in {"active", "unavailable"} else 0
    assert calls == ["https://guard.example/api/guard/policy/delivery"] * expected_call_count
    capabilities = replace(
        runtime.capabilities, features=tuple(x for x in runtime.capabilities.features if x != status.FEATURE)
    )
    monkeypatch.setattr(status, "_native_runtime_status_memo", lambda: replace(runtime, capabilities=capabilities))
    assert (payload, text) == run()
    delivery = cast(dict[str, object], payload["delivery"])
    if cloud_state == "active":
        assert delivery["available"] is True
        assert "Live version: 8 (bundle 7)" in text
        assert "598 applied, 2 pending, 0 rejected (1 inactive device not counted)" in text
        selected = cast(dict[str, object], delivery["thisDevice"])
        assert selected["name"] == "😀" * 127 + " "
    else:
        reason = "not_signed_in" if cloud_state == "signed_out" else cloud_state
        assert delivery == {"available": False, "reason": reason}
        assert f"Cloud delivery: unavailable ({reason})" in text


def test_maximum_native_status_facts_fit_without_dropping_devices() -> None:
    caption = "😀" * 400
    response = {
        "devices": [{"id": caption, "name": caption, "state": caption, "reason": caption}] * 500,
        "versionNumber": 17,
        "stateCounts": {"applied": 500, "pending": 0, "rejected": 0},
        "inactiveDeviceCount": 0,
        "deviceCount": 500,
        "unrelated": {"ignored": caption * 10_000},
    }
    framed = status._frame_delivery({"response": response})
    payload = cast(dict[str, object], framed["response"])
    assert "unrelated" not in payload
    assert len(cast(list[object], payload["devices"])) == 500
    assert len(json.dumps(framed).encode("ascii")) < 4 * 1024 * 1024


@pytest.mark.usefixtures("native_approval_reuse_runtime")
@pytest.mark.parametrize("malformed", [False, True], ids=["refused", "unbound"])
def test_passive_report_failure_does_not_repeat_cloud_read_or_run_legacy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, malformed: bool
) -> None:
    calls: list[str] = []

    def delivery(_store: GuardStore) -> dict[str, object]:
        calls.append("cloud")
        return {"reason": "unavailable"}

    def refusal(kind: str, _args: object) -> dict[str, object]:
        assert kind == "policy_delivery_status"
        calls.append("native")
        if malformed:
            return {"payload": {"delivery": {}}, "text": "bad payload"}
        raise status.NativeRunnerAuthorityError("fixture unavailable")

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("A failed request to a capable runtime must not fall back.")

    monkeypatch.setattr(status, "_read_delivery", delivery)
    monkeypatch.setattr(status, "native_runner_authority", refusal)
    monkeypatch.setattr(status, "policy_status_payload", no_legacy)
    monkeypatch.setattr(status.legacy, "project_local", no_legacy)
    assert main(["guard", "policy", "status", "--home", str(tmp_path / "fixture-home"), "--format", "json"]) == 4
    payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert payload["error"] == "native_policy_delivery_status_unavailable"
    assert calls == ["cloud", "native"]


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_full_unicode_device_list_fits_bound_native_request_and_reply(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = {"id": "😀" * 128, "name": "😀" * 128, "state": "pending", "reason": "😀" * 200}
    response = {"versionNumber": 1, "devices": [entry] * 500}

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("The maximum supported status input and output must both fit the native transport.")

    monkeypatch.setattr(status, "_read_delivery", lambda _store: {"response": response, "installation_id": entry["id"]})
    monkeypatch.setattr(status, "policy_status_payload", no_legacy)
    argv = ["guard", "policy", "status", "--home", str(tmp_path / "fixture-home")]
    assert main([*argv, "--format", "json"]) == 0
    report = cast(dict[str, object], json.loads(capsys.readouterr().out))
    delivery = cast(dict[str, object], report["delivery"])
    assert delivery["devices"] == [entry] * 500
    assert delivery["thisDevice"] == entry
    assert main(argv) == 0
    text = capsys.readouterr().out
    assert "Cloud version 1: 0 applied, 500 pending, 0 rejected" in text
    assert f"This device: pending ({entry['reason']})" in text
