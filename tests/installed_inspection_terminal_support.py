"""Selected-edge terminal inspection with an inert synthetic native judgement."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from ci.guard_daemon_harness import GuardDaemonServer
from ci.native_runtime.probe_installed_native_extensions import provision
from codex_plugin_scanner.guard import extension_control_host
from codex_plugin_scanner.guard.cli.command_inspection_client import inspect_through_daemon
from codex_plugin_scanner.guard.native_daemon_client import (
    GuardDaemonRequestError,
    GuardSurfaceDaemonClient,
    read_guard_health_details,
)
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.guard.runtime import command_inspection
from codex_plugin_scanner.guard.runtime import command_inspection_terminal_wire as terminal
from codex_plugin_scanner.guard.runtime.command_extensions import CommandSafetyExtensionRegistry
from codex_plugin_scanner.guard.runtime.extension_control_runtime import ExtensionControlRuntimeSnapshot
from codex_plugin_scanner.guard.store import GuardStore

_FEATURE = "command-inspection-terminal-v1"
_INSPECT = "/v1/extension-controls/inspect"
_COMMAND = "echo synthetic-terminal"
_REASON = "Synthetic native decision remains blocked."
_CODE = "synthetic_terminal_block"


class _Model:
    normalized_text = _COMMAND
    wrapper_chain = ()
    confidence = "uncertain"

    def __init__(self, *, unsupported: bool) -> None:
        self.unsupported = unsupported

    def to_dict(self) -> dict[str, object]:
        facts: dict[str, object] = {"normalized_text": self.normalized_text}
        if self.unsupported:
            # JSON-representable legacy display metadata outside the strict
            # terminal facts domain. It must not trigger another evaluation.
            facts["duration"] = 1.25
        return facts


def exercise_installed_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, current: bool, selected: tuple[Path, str, str]
) -> None:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    wheel = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        for relative in (
            "guard/native_daemon_client_exchange.py",
            "guard/extension_control_host.py",
            "guard/extension_controls/extension_control_api.py",
            "guard/extension_controls/extension_control_inspection.py",
            "guard/runtime/command_inspection.py",
            "guard/runtime/command_inspection_legacy.py",
            "guard/runtime/command_inspection_terminal_wire.py",
        ):
            assert (package / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
    status = native_runtime_status()
    assert status.identity and status.capabilities
    assert (status.identity.path.resolve(), status.identity.sha256, status.capabilities.build_sha) == selected
    assert (_FEATURE in status.capabilities.features) is current
    assert ("command-inspection-phase-v1" in status.capabilities.features) is current

    home = tmp_path / "terminal-home"
    workspace = home / "workspace"
    workspace.mkdir(parents=True)
    guard_home = home / "guard"
    monkeypatch.setenv("HOL_GUARD_TEST_KEYRING_FILE", str(home / "synthetic-keyring.json"))
    store = GuardStore(guard_home, prime_policy_integrity=False, allow_system_keyring=False)
    provision(store)

    reviews: list[dict[str, object]] = []
    offers: list[tuple[str | None, bool]] = []
    unsupported = False
    corrupt = False
    raised = False
    evaluation_failed = False

    def review(command: str, **kwargs: object) -> SimpleNamespace:
        assert command == _COMMAND
        reviews.append(kwargs)
        if evaluation_failed:
            raise UnicodeEncodeError("utf-8", "\udcff", 0, 1, "synthetic evaluator encoding failure")
        return SimpleNamespace(
            evaluation=SimpleNamespace(command=_Model(unsupported=unsupported)),
            snapshot=None,
            payload={
                "decision": "deny",
                "minimum_action": "block",
                "policy_action": "block",
                "reason_code": _CODE,
                "reason": _REASON,
                "explicitly_benign": False,
                "command_extensions": {"evaluation_error": "native_command_evaluation_failed"},
            },
        )

    def forbidden(*_args: object, **_kwargs: object) -> None:
        pytest.fail("the named block must not reparse or evaluate another action")

    monkeypatch.setattr(command_inspection, "review_command_native", review)
    monkeypatch.setattr(command_inspection, "extract_sensitive_tool_action_request", forbidden)
    monkeypatch.setattr(command_inspection, "build_tool_action_request_artifact", forbidden)
    # This fixture uses the real registry/snapshot, worker API, producer,
    # authenticated loopback native edge and paired resident bridge. Only the
    # native judgement above is inert; the terminal response is not mocked.
    original = extension_control_host.ExtensionControlHost.respond

    def observe(self, method, path, payload, *, terminal_offer=None):
        answer = original(self, method, path, payload, terminal_offer=terminal_offer)
        if method == "POST" and path == _INSPECT:
            marked = terminal.REPLY_FIELD in answer
            offers.append((terminal_offer, marked))
            if raised:
                assert marked and terminal_offer == terminal.VERSION
                raise RuntimeError("synthetic delivered inspection error")
            if corrupt:
                assert marked and terminal_offer == terminal.VERSION
                # Change only this synthetic completed marker after real
                # production. The accepted direct request must be rejected.
                return {**answer, terminal.REPLY_FIELD: "invalid-terminal-fixture"}
        return answer

    monkeypatch.setattr(extension_control_host.ExtensionControlHost, "respond", observe)
    daemon = GuardDaemonServer(store, home_dir=home)
    try:
        daemon.start()
        daemon.wait_for_hook_worker()
        url = f"http://127.0.0.1:{daemon.port}"
        auth = daemon.auth_token
        details = read_guard_health_details(url, auth, timeout=5.0)
        assert details is not None and details["ok"] is True
        assert details["pid"] == daemon.native_pid
        assert Path(str(details["guard_home"])).resolve() == guard_home.resolve()
        client = GuardSurfaceDaemonClient(url, auth)
        controls = client._get("/v1/extension-controls/effective", timeout=30.0)
        assert controls.get("health") == "protected"
        assert isinstance(controls.get("catalog_digest"), str)
        assert isinstance(controls.get("revision"), int)

        payload = {
            "command": " " + _COMMAND + " ",
            "cwd": str(workspace),
            "home_dir": str(home),
            # A public payload field is never the private edge offer.
            terminal.OFFER_FIELD: terminal.VERSION,
        }

        # Existing edge authentication must reject before any producer or
        # classifier sees the request, even with a public marker.
        unauthenticated = GuardSurfaceDaemonClient(url, "synthetic-invalid-token")
        with pytest.raises(GuardDaemonRequestError) as refused:
            unauthenticated.inspect_command(payload)
        assert refused.value.status in (401, 403)
        assert offers == [] and reviews == []

        # These real validation errors are returned before any inert evaluator.
        # Both current and prior keep the direct API's exact public status/code.
        for field, invalid, code in (
            ("cwd", "relative", "invalid_cwd"),
            ("home_dir", "relative", "invalid_home_dir"),
            ("command", " ", "invalid_inspection_command"),
        ):
            with pytest.raises(GuardDaemonRequestError) as rejected:
                client.inspect_command({**payload, field: invalid})
            assert rejected.value.status == 400 and rejected.value.code == code
            assert offers == [(terminal.VERSION if current else None, False)] and not reviews
            offers.clear()

        def assert_single(expected_marked: bool) -> None:
            assert offers == [(terminal.VERSION if current else None, expected_marked)]
            assert len(reviews) == 1
            actual = reviews[0]
            registry = actual["registry"]
            snapshot = actual["extension_control_snapshot"]
            assert isinstance(registry, CommandSafetyExtensionRegistry)
            assert isinstance(snapshot, ExtensionControlRuntimeSnapshot)
            assert registry.catalog_digest == snapshot.catalog_digest == controls["catalog_digest"]
            assert actual["guard_home"] == guard_home
            assert actual["cwd"] == workspace.resolve() and actual["home_dir"] == home.resolve()
            assert actual["timeout_seconds"] == command_inspection.INSPECTION_NATIVE_TIMEOUT_SECONDS
            offers.clear()
            reviews.clear()

        for unsupported_case in (False, True):
            unsupported = unsupported_case
            # The old oracle uses the exact public no-offer producer, with
            # one inert call. It doesn't touch the daemon or its response.
            expected = command_inspection.inspect_command(_COMMAND, cwd=workspace, home_dir=home, guard_home=guard_home)
            assert len(reviews) == 1 and offers == []
            reviews.clear()
            assert expected["status"] == "review" and expected["minimum_action"] == "block"
            actual = client.inspect_command(payload)
            assert actual == expected
            assert terminal.REPLY_FIELD not in actual and terminal.OFFER_FIELD not in actual
            assert_single(current and not unsupported)

        # The command is valid, but a downstream evaluator cannot encode a
        # path. The selected current and prior workers both report a failed
        # inspection, not a validation error or another evaluation.
        unsupported = False
        evaluation_failed = True
        unavailable = inspect_through_daemon(
            _COMMAND,
            guard_home=guard_home,
            workspace=workspace,
            home=home,
            client_for=lambda _home: client,
            ensure_daemon=forbidden,
            sleep=forbidden,
        )
        assert unavailable["status"] == "native_unavailable" and unavailable["minimum_action"] == "block"
        readiness = unavailable.get("readiness")
        assert isinstance(readiness, dict)
        assert readiness["state"] == "failed" and readiness["safe_verdict"] is False
        assert readiness["reason_code"] == "native_evaluation_failed"
        assert unavailable["command_model"] is None
        assert "synthetic evaluator encoding failure" not in str(unavailable)
        assert_single(current)
        evaluation_failed = False

        # A completed but corrupt terminal reply is a fixed HTTP rejection.
        # Neither the direct client nor the real CLI may replay the evaluation.
        if current:
            unsupported = False
            corrupt = True
            with pytest.raises(GuardDaemonRequestError) as rejected:
                client.inspect_command(payload)
            assert rejected.value.status == 502 and rejected.value.code == "inspection_terminal_rejected"
            assert_single(True)
            unavailable = inspect_through_daemon(
                _COMMAND,
                guard_home=guard_home,
                workspace=workspace,
                home=home,
                client_for=lambda _home: client,
                ensure_daemon=forbidden,
                sleep=forbidden,
            )
            assert unavailable["status"] == "native_unavailable" and unavailable["minimum_action"] == "block"
            readiness = unavailable.get("readiness")
            assert isinstance(readiness, dict)
            assert readiness["state"] == "failed" and readiness["safe_verdict"] is False
            assert readiness["reason_code"] == "inspection_terminal_rejected"
            assert unavailable["command_model"] is None
            classification = unavailable.get("classification")
            assert isinstance(classification, dict)
            assert "No verdict" in str(classification["reason"])
            assert terminal.REPLY_FIELD not in unavailable and terminal.OFFER_FIELD not in unavailable
            assert_single(True)
            corrupt = False
            raised = True
            with pytest.raises(GuardDaemonRequestError) as rejected:
                client.inspect_command(payload)
            assert rejected.value.status == 502 and rejected.value.code == "inspection_result_unavailable"
            assert_single(True)
            unavailable = inspect_through_daemon(
                _COMMAND,
                guard_home=guard_home,
                workspace=workspace,
                home=home,
                client_for=lambda _home: client,
                ensure_daemon=forbidden,
                sleep=forbidden,
            )
            readiness = unavailable.get("readiness")
            assert isinstance(readiness, dict)
            assert readiness["reason_code"] == "inspection_result_unavailable" and readiness["safe_verdict"] is False
            assert readiness["state"] == "failed" and unavailable["minimum_action"] == "block"
            assert unavailable["command_model"] is None
            assert "synthetic delivered inspection error" not in str(unavailable)
            assert_single(True)
            raised = False

        after = client._get("/v1/extension-controls/effective", timeout=30.0)
        assert after.get("health") == "protected"
        assert after.get("revision") == controls["revision"]
        assert after.get("catalog_digest") == controls["catalog_digest"]
    finally:
        daemon.stop()
