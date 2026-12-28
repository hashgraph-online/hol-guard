"""Only a newly negotiated selected runtime opts into inspection phase classification."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.native_daemon_client import GuardDaemonRequestError


@pytest.mark.parametrize("selection", ["prior", "terminal_only", "phase"])
@pytest.mark.parametrize("outcome", ["typed", "timeout", "invalid", "connect", "unknown"])
def test_inspection_transport_uses_one_selected_runtime_and_only_current_phase_code(monkeypatch, selection, outcome):
    import subprocess

    from codex_plugin_scanner.guard import native_daemon_client, native_runtime

    selected = []
    launches = []
    features = {
        "prior": ("daemon-client-v1",),
        "terminal_only": ("daemon-client-v1", "command-inspection-terminal-v1"),
        "phase": ("daemon-client-v1", "command-inspection-terminal-v1", "command-inspection-phase-v1"),
    }[selection]

    def select(*, deadline_monotonic):
        selected.append(deadline_monotonic)
        return SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=Path("/synthetic/selected-runtime")),
            capabilities=SimpleNamespace(features=features),
        )

    def launch(argv, **kwargs):
        launches.append((argv, json.loads(kwargs["input"])))
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(argv, 10)
        payload = {
            "typed": {
                "error": "inspection_result_unavailable",
                "message": "Guard inspection result is unavailable",
                "status": None,
            },
            "connect": {"error": "transport", "message": "Guard daemon request failed", "status": None},
            "unknown": {"error": "future_error", "message": "unknown", "status": None},
        }.get(outcome)
        return SimpleNamespace(
            returncode=0, stdout=b"invalid" if outcome == "invalid" else json.dumps(payload).encode()
        )

    monkeypatch.setattr(native_runtime, "native_runtime_status", select)
    monkeypatch.setattr(native_daemon_client.subprocess, "run", launch)
    client = native_daemon_client.GuardSurfaceDaemonClient("http://127.0.0.1:1", "synthetic")
    with pytest.raises(GuardDaemonRequestError) as failed:
        client.inspect_command({"command": "echo synthetic"})
    assert failed.value.code == (
        "inspection_result_unavailable" if selection == "phase" and outcome != "connect" else None
    )
    assert len(selected) == len(launches) == 1
    argv, request = launches[0]
    assert argv == [str(Path("/synthetic/selected-runtime")), "daemon-client", "--stdin"]
    assert request["method"] == "POST" and request["path"] == "/v1/extension-controls/inspect"


def test_unrelated_daemon_transport_does_not_use_inspection_selection(monkeypatch):
    from codex_plugin_scanner.guard import native_daemon_client, native_runtime

    def forbidden(*args, **kwargs):
        pytest.fail("only inspection should use phase-aware selection")

    monkeypatch.setattr(native_runtime, "native_runtime_status", forbidden)
    monkeypatch.setattr(native_daemon_client, "_runtime_path", lambda: "/synthetic/selected-runtime")
    monkeypatch.setattr(
        native_daemon_client.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=json.dumps({"error": "transport", "status": None}).encode()
        ),
    )
    client = native_daemon_client.GuardSurfaceDaemonClient("http://127.0.0.1:1", "synthetic")
    with pytest.raises(native_daemon_client.GuardDaemonTransportError) as failed:
        client._post("/v1/extension-controls/test", {})
    assert failed.value.code is None


@pytest.mark.parametrize(
    "case", ["valid_cold", "malformed_cold", "wrong_command", "unknown_http", "fixed_502", "predelivery_401"]
)
def test_current_phase_requires_bound_readiness_or_explicit_http(monkeypatch, case):
    from codex_plugin_scanner.guard import native_daemon_client, native_runtime
    from codex_plugin_scanner.guard.runtime.command_inspection import unavailable_command_inspection

    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=Path("/synthetic/selected-runtime")),
        capabilities=SimpleNamespace(features=("daemon-client-v1", "command-inspection-phase-v1")),
    )
    selected = []
    calls = []
    body = unavailable_command_inspection("echo synthetic")
    if case == "malformed_cold":
        body.pop("readiness")
    elif case == "wrong_command":
        body["command"] = "other command"
    reply = {"ok": body}
    if case in {"unknown_http", "fixed_502", "predelivery_401"}:
        code = {
            "unknown_http": "unknown",
            "fixed_502": "inspection_result_unavailable",
            "predelivery_401": "unauthorized",
        }[case]
        reply = {
            "error": "http",
            "status": 401 if case == "predelivery_401" else 502,
            "message": "synthetic",
            "code": code,
            "recovery_action": None,
        }

    def select(**kwargs):
        selected.append(kwargs)
        return status

    def launch(*args, **kwargs):
        calls.append(json.loads(kwargs["input"]))
        return SimpleNamespace(returncode=0, stdout=json.dumps(reply).encode())

    monkeypatch.setattr(native_runtime, "native_runtime_status", select)
    monkeypatch.setattr(native_daemon_client.subprocess, "run", launch)
    client = native_daemon_client.GuardSurfaceDaemonClient("http://127.0.0.1:1", "synthetic")
    if case == "valid_cold":
        assert client.inspect_command({"command": "echo synthetic"}) == body
    else:
        with pytest.raises(GuardDaemonRequestError) as failed:
            client.inspect_command({"command": "echo synthetic"})
        expected_status = {"predelivery_401": 401, "fixed_502": 502}.get(case)
        expected_code = "unauthorized" if case == "predelivery_401" else "inspection_result_unavailable"
        assert failed.value.status == expected_status and failed.value.code == expected_code
    assert len(selected) == len(calls) == 1


def test_selection_error_is_proven_predelivery_and_does_not_launch(monkeypatch):
    from codex_plugin_scanner.guard import native_daemon_client, native_runtime

    def failed(**kwargs):
        raise RuntimeError("synthetic selection failure")

    def forbidden(*args, **kwargs):
        pytest.fail("unavailable selected runtime must not launch")

    monkeypatch.setattr(native_runtime, "native_runtime_status", failed)
    monkeypatch.setattr(native_daemon_client.subprocess, "run", forbidden)
    client = native_daemon_client.GuardSurfaceDaemonClient("http://127.0.0.1:1", "synthetic")
    with pytest.raises(native_daemon_client.GuardDaemonTransportError) as error:
        client.inspect_command({"command": "echo synthetic"})
    assert error.value.code is None


@pytest.mark.parametrize(
    "raw",
    [
        b'{"error":"unknown","error":"transport","status":null,"message":"synthetic"}',
        b'{"error":"transport","status":null,"message":"synthetic","field":NaN}',
        b'{"error":"transport","status":null,"message":"synthetic","field":1e9999}',
    ],
)
def test_current_phase_rejects_ambiguous_json_without_changing_prior_parser(monkeypatch, raw):
    from codex_plugin_scanner.guard import native_daemon_client, native_runtime

    features = ["daemon-client-v1"]
    calls = []

    def select(**kwargs):
        return SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=Path("/synthetic/selected-runtime")),
            capabilities=SimpleNamespace(features=tuple(features)),
        )

    def launch(*args, **kwargs):
        calls.append(kwargs["input"])
        return SimpleNamespace(returncode=0, stdout=raw)

    monkeypatch.setattr(native_runtime, "native_runtime_status", select)
    monkeypatch.setattr(native_daemon_client.subprocess, "run", launch)
    client = native_daemon_client.GuardSurfaceDaemonClient("http://127.0.0.1:1", "synthetic")
    with pytest.raises(native_daemon_client.GuardDaemonTransportError):
        client.inspect_command({"command": "echo synthetic"})
    features.append("command-inspection-phase-v1")
    with pytest.raises(GuardDaemonRequestError) as failed:
        client.inspect_command({"command": "echo synthetic"})
    assert failed.value.code == "inspection_result_unavailable" and failed.value.status is None
    assert len(calls) == 2
