"""The public offline status only prints complete, bounded native reports."""

from __future__ import annotations

import argparse
import io
import json
import os
import sqlite3
from pathlib import Path
from typing import NoReturn, cast

import pytest

from codex_plugin_scanner.guard.cli import (
    cloud_actions_health,
    commands_dispatch_cloud_actions_ai_tools,
)
from codex_plugin_scanner.guard.cli import (
    commands_dispatch_cloud_actions_status as status_module,
)
from codex_plugin_scanner.guard.cli.commands_dispatch_cloud_actions import _Reply  # pyright: ignore[reportPrivateUsage]
from codex_plugin_scanner.guard.mdm import runtime_request

_SCHEMA = "guard.cloud-actions.offline-status.v1"
_FEATURE = "native-cloud-actions-offline-status-v1"
_NOW = "2030-01-01T00:00:00Z"
_WORKSPACE = "fixture"
_MESSAGE = "Complete offline text report"
_FIELDS: dict[str, object] = {
    "state": "paired",
    "accounts": "not_available_yet",
    "included_actions": "not_available_yet",
    "cloud_url": "https://placeholder.example",
    "cloud_workspace": _WORKSPACE,
    "cloud_actions": "on",
    "checked_at": _NOW,
    "service": {"state": "not_checked", "message": "Not checked (--offline)."},
    "workspace_matches": True,
}


def _do_not_call(*_args: object, **_kwargs: object) -> NoReturn:
    pytest.fail("offline native status must not use this path")


def _status(*, as_json: bool) -> tuple[int, str]:
    stream = io.StringIO()
    args = argparse.Namespace(
        offline=True,
        cloud_actions_command="status",
        cloud_workspace=_WORKSPACE,
        json=as_json,
    )
    return status_module.status(args, _Reply(args, stream)), stream.getvalue()


def _stub_runtime(
    monkeypatch: pytest.MonkeyPatch,
    home: Path,
    *,
    offered: bool,
    answer: dict[str, object] | None,
) -> list[dict[str, object]]:
    requests: list[dict[str, object]] = []

    def native(
        feature: str, command: str, request: runtime_request.RequestWithFeatures, **bounds: object
    ) -> dict[str, object] | None:
        assert feature == "native-cloud-actions-connect-v1"
        assert command == "cloud-actions-offline-status"
        assert bounds == {"output_limit": 65537, "timeout_seconds": 5.0, "bounded_input": True}
        wire = request.build((_FEATURE,) if offered else ())
        if wire is None:
            return None
        assert isinstance(wire, str)
        requests.append(cast("dict[str, object]", json.loads(wire)))
        return answer

    monkeypatch.setattr(runtime_request, "runtime_answer", native)

    def settings_home(_args: object) -> Path:
        return home

    monkeypatch.setattr(commands_dispatch_cloud_actions_ai_tools, "settings_guard_home", settings_home)
    monkeypatch.setattr(cloud_actions_health, "checked_at", lambda: _NOW)
    monkeypatch.setattr(cloud_actions_health, "check_service", _do_not_call)
    monkeypatch.setattr(status_module, "_paired", _do_not_call)
    monkeypatch.delenv("HOL_GUARD_STAGING_ORIGIN", raising=False)
    return requests


@pytest.mark.parametrize("as_json", [False, True])
def test_offline_status_uses_one_bound_native_report_without_legacy_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, as_json: bool
) -> None:
    requests = _stub_runtime(
        monkeypatch,
        tmp_path,
        offered=True,
        answer={"schema": _SCHEMA, "result": "report", "message": _MESSAGE, "fields": _FIELDS},
    )
    monkeypatch.setattr(status_module, "_saved_pairing", _do_not_call)
    code, output = _status(as_json=as_json)
    assert code == 0
    assert requests == [
        {
            "schema": _SCHEMA,
            "guard_home": str(tmp_path),
            "requested_workspace": _WORKSPACE,
            "checked_at": _NOW,
            "staging_setting": "",
        }
    ]
    assert not list(tmp_path.iterdir())
    if as_json:
        assert json.loads(output) == {"schema": "guard.cloud-actions.v1", "command": "status", **_FIELDS}
    else:
        assert output == _MESSAGE + "\n"


@pytest.mark.parametrize("offered", [False, True])
def test_offline_status_only_uses_legacy_for_older_runtime_or_explicit_size_refusal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, offered: bool
) -> None:
    requests = _stub_runtime(
        monkeypatch,
        tmp_path,
        offered=offered,
        answer={"schema": _SCHEMA, "result": "output_limit"},
    )
    reads: list[Path] = []
    selections: list[Path] = []

    def select_home(_args: object) -> Path:
        selections.append(tmp_path)
        return tmp_path

    def legacy(guard_home: Path) -> None:
        reads.append(guard_home)

    monkeypatch.setattr(commands_dispatch_cloud_actions_ai_tools, "settings_guard_home", select_home)
    monkeypatch.setattr(status_module, "_saved_pairing", legacy)
    code, output = _status(as_json=True)
    assert code == 0
    assert json.loads(output)["state"] == "not_paired"
    assert reads == selections == [tmp_path]
    assert len(requests) == int(offered)


@pytest.mark.parametrize(
    "answer",
    [
        None,
        {"schema": _SCHEMA, "result": "report", "message": _MESSAGE, "fields": {"state": "paired"}},
        {"schema": _SCHEMA, "result": "report", "message": _MESSAGE, "fields": {**_FIELDS, "checked_at": "other"}},
        {"schema": _SCHEMA, "result": "report", "message": _MESSAGE, "fields": {**_FIELDS, "schema": "other"}},
    ],
)
def test_offline_status_does_not_claim_success_or_retry_a_failed_current_runtime(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: dict[str, object] | None
) -> None:
    requests = _stub_runtime(monkeypatch, tmp_path, offered=True, answer=answer)
    monkeypatch.setattr(status_module, "_saved_pairing", _do_not_call)
    code, output = _status(as_json=True)
    assert code == 3
    assert json.loads(output)["reason"] == "offline_status_native_unavailable"
    assert len(requests) == 1


def test_bounded_native_write_failure_keeps_offline_status_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard.cli import oauth_client

    requests = _stub_runtime(monkeypatch, tmp_path, offered=True, answer=None)
    # Ordinary synthetic metadata, with the child transport entirely stubbed.
    origins = frozenset(f"https://fixture-{index:04d}.example" for index in range(400))
    monkeypatch.setattr(oauth_client, "configured_guard_staging_origins", lambda: origins)
    monkeypatch.setattr(status_module, "_saved_pairing", _do_not_call)

    code, output = _status(as_json=True)

    assert code == 3
    assert json.loads(output)["reason"] == "offline_status_native_unavailable"
    assert len(requests) == 1 and 8192 < len(json.dumps(requests[0])) <= 65536
    assert not list(tmp_path.iterdir())


@pytest.mark.skipif(not os.supports_bytes_environ, reason="requires POSIX environment bytes")
def test_unencodable_staging_origin_preserves_empty_offline_status(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard.cli.oauth_client import configured_guard_staging_origins

    requests = _stub_runtime(monkeypatch, tmp_path, offered=True, answer=None)
    raw = b"https://fixture-\xff.example"
    if not any(0xDC80 <= ord(char) <= 0xDCFF for char in os.fsdecode(raw)):
        pytest.skip("environment decoding has no surrogate for the fixture")
    monkeypatch.setitem(os.environb, b"HOL_GUARD_STAGING_ORIGIN", raw)
    assert configured_guard_staging_origins() == {os.fsdecode(raw)}

    code, output = _status(as_json=True)

    assert code == 0
    assert json.loads(output)["state"] == "not_paired"
    assert not requests
    assert not list(tmp_path.iterdir())


def test_installed_native_offline_status_reads_only_fixed_pairing_rows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    status = native_runtime_status()
    if status.capabilities is None or _FEATURE not in status.capabilities.features:
        pytest.skip("installed native provider does not offer offline status")
    _seed_pairing(tmp_path)
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}

    def settings_home(_args: object) -> Path:
        return tmp_path

    monkeypatch.setattr(commands_dispatch_cloud_actions_ai_tools, "settings_guard_home", settings_home)
    monkeypatch.setattr(cloud_actions_health, "checked_at", lambda: _NOW)
    monkeypatch.setattr(cloud_actions_health, "check_service", _do_not_call)
    monkeypatch.setattr(status_module, "_paired", _do_not_call)
    monkeypatch.setattr(status_module, "_saved_pairing", _do_not_call)
    code, output = _status(as_json=True)
    assert code == 0
    assert json.loads(output) == {
        "schema": "guard.cloud-actions.v1",
        "command": "status",
        **_FIELDS,
        "cloud_url": "https://hol.org",
    }
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


def _seed_pairing(home: Path) -> None:
    database = home / "guard.db"
    conn = sqlite3.connect(database)
    try:
        _ = conn.execute("create table sync_state (state_key text primary key, payload_json text not null)")
        rows = [
            (
                "oauth_local_credentials",
                {
                    "issuer": "https://hol.org",
                    "client_id": "fixture-client",
                    "grant_id": "fixture-grant",
                    "workspace_id": _WORKSPACE,
                },
            ),
            ("cloud_actions_connect:fixture-grant", {"status": "on", "workspace_id": "other"}),
        ]
        _ = conn.executemany("insert into sync_state values (?, ?)", [(key, json.dumps(value)) for key, value in rows])
        conn.commit()
    finally:
        conn.close()


@pytest.mark.skipif(os.name != "posix", reason="POSIX filesystem-byte path")
@pytest.mark.parametrize("as_json", [False, True])
def test_non_utf8_home_uses_local_display_without_native_path_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, as_json: bool
) -> None:
    plain = tmp_path / "ordinary"
    raw_name = b"guard-\xff"
    non_utf8 = tmp_path / os.fsdecode(raw_name)
    assert os.fsencode(non_utf8.name) == raw_name
    if not any(0xDC80 <= ord(char) <= 0xDCFF for char in non_utf8.name):
        pytest.skip("filesystem encoding does not produce a surrogate for the fixture")
    for home in (plain, non_utf8):
        home.mkdir()
        _seed_pairing(home)
    current = plain

    def settings_home(_args: object) -> Path:
        return current

    monkeypatch.setattr(commands_dispatch_cloud_actions_ai_tools, "settings_guard_home", settings_home)
    monkeypatch.setattr(cloud_actions_health, "checked_at", lambda: _NOW)
    monkeypatch.setattr(cloud_actions_health, "check_service", _do_not_call)
    monkeypatch.setattr(status_module, "_paired", _do_not_call)
    monkeypatch.delenv("HOL_GUARD_STAGING_ORIGIN", raising=False)
    monkeypatch.setattr(runtime_request, "runtime_answer", lambda *_args, **_kwargs: None)
    expected = _status(as_json=as_json)
    assert expected[0] == 0 and "fixture" in expected[1]

    current = non_utf8
    before = {path.name: path.read_bytes() for path in current.iterdir()}
    parser_calls = 0

    def path_free_parser(_feature: str, command: str, request: dict[str, object], **_bounds: object) -> None:
        nonlocal parser_calls
        assert command == "cloud-actions-connect"
        assert request in (
            {"op": "report", "value": {"status": "on", "workspace_id": "other"}},
            {"op": "summary", "paired": True, "report": None},
        )
        parser_calls += 1

    monkeypatch.setattr(runtime_request, "runtime_answer", path_free_parser)
    assert _status(as_json=as_json) == expected
    assert parser_calls == 2
    assert {path.name: path.read_bytes() for path in current.iterdir()} == before
