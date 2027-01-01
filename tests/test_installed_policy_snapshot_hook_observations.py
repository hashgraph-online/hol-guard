"""Real installed current/prior publisher and resident hook-fact wire proof."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple, TypedDict
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_policy_publisher_transitions as transitions
from codex_plugin_scanner.guard import native_policy_snapshot_business_bridge as business
from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as direct_lane
from codex_plugin_scanner.guard.hook_review.hook_fail_closed import PAUSE_DELIVERY
from codex_plugin_scanner.guard.native_hook_availability import native_worker_dispatch
from codex_plugin_scanner.guard.native_hook_review_binding import native_hook_review_binding
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import (
    DIRECT_LANE_OBSERVATIONS_FEATURE,
    direct_lane_binding,
    direct_lane_observations,
)
from codex_plugin_scanner.guard.native_policy_snapshot_publisher_transport import _publish_snapshot_v3
from codex_plugin_scanner.guard.native_resident_client import close_native_residents, native_resident_client_request
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.store import GuardStore
from tests.contained_request_scope_support import test_installed_contained_launch_scope_mismatch  # noqa: F401

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
]

_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
_CONFIG = {
    "mode": "prompt",
    "protection_posture": "protected",
    "security_level": "balanced",
    "default_action": "warn",
    "unknown_publisher_action": "review",
    "changed_hash_action": "require-reapproval",
    "new_network_domain_action": "warn",
    "subprocess_action": "warn",
    "risk_actions": {"prompt_injection": "block"},
    "harness_risk_actions": {},
    "harness_actions": {},
    "publisher_actions": {},
    "artifact_actions": {},
    "sandbox_analysis": "off",
    "receipt_redaction_level": "full",
}


class _HookFields(TypedDict):
    home_dir: str
    harness_postures: dict[str, str]
    local_cli_block_rules: bool
    evidence_drain: bool
    contained_sink_command: list[str]
    integrity_key: tuple[bytes, str]


def _check_binding_delivery(home: Path) -> None:
    # Both generations can issue binding tokens. Only the newer one supports
    # review_bind, so the worker must finish locally with the packaged plan.
    marker = {"phase": "committed", "epoch": 1}
    before = native_hook_review_binding(marker, b"policy", 1, home)
    same = native_hook_review_binding(marker, b"policy", 1, home)
    changed = native_hook_review_binding(marker, b"policy", 2, home)
    assert before and same == before and changed and changed != before
    routes = PAUSE_DELIVERY["handoff"]["binding"]["routes"]
    for start, end, accepted in (
        (None, None, False),
        (None, changed, False),
        (before, None, False),
        (before, changed, False),
        (before, same, True),
    ):
        route = routes[1][int(start is not None)]
        assert route["compare"] is (start is not None)
        assert route["bound"] is (start is not None)
        refusal = route["refusal"][int(start == end)]
        assert refusal == (None if accepted else "native_command_control_fence_unavailable")


def test_installed_unbound_flush_requires_a_resident_reply(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.native_policy_snapshot_windows_key import provision_native_policy_verifier_key
    from codex_plugin_scanner.guard.resident_evidence_drain import ResidentEvidenceDrain

    home = tmp_path.resolve() / "unbound-guard"
    GuardStore(home, prime_policy_integrity=False, allow_system_keyring=False)
    status = native_runtime_status()
    assert status.identity is not None
    executable = status.identity.path
    assert executable == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    publisher = SimpleNamespace(
        _last_runtime_status=status, direct_evidence_transport=lambda: (executable, native_resident_client_request)
    )

    class DrainHost(NamedTuple):
        guard_home: Path
        policy_snapshot_publisher: object
        activity_writer: object | None

    drain = ResidentEvidenceDrain(DrainHost(home, publisher, None))
    try:
        # The unpublished resident has no verifier and refuses a final flush.
        drain.drain_once(deadline_monotonic=time.monotonic() + 4)
        assert drain._consumer_quiesced is False and drain.failures == 1
        assert close_native_residents(home)
        provision_native_policy_verifier_key(home, bytes(range(32)))
        assert drain.stop(timeout_seconds=10)
        assert drain._consumer_quiesced is True and drain.pages > 0
        assert drain.records == 0
    finally:
        close_native_residents(home)


def _standalone_outage(
    payload: dict[str, object], *, watch_continue: bool = False, **fields: str
) -> dict[str, object] | None:
    """Exercise the installed standalone command with the worker's read-only frame."""
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer
    from codex_plugin_scanner.guard.native_hook_availability import offline_availability, outage_request

    protocol = offline_availability()["outage_protocol"]
    request = outage_request(payload, watch_continue, **fields)
    assert isinstance(request["payload"], dict) and "tool_input" not in request["payload"]
    return runtime_answer(
        "native-hook-unavailable-event-v1",
        "hook-unavailable-event",
        {"harness": "codex", **request},
        output_limit=protocol["limit"],
        timeout_seconds=protocol["seconds"],
        allow_bundled_helper=True,
    )


def test_installed_read_only_outage_ignores_oversized_tool_input(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker_unavailable import render_outage
    from codex_plugin_scanner.guard.native_hook_availability import outage_request
    from codex_plugin_scanner.guard.native_hook_edge_envelope import edge_projection
    from codex_plugin_scanner.guard.native_hook_render import native_unavailable_event_response
    from codex_plugin_scanner.guard.native_policy_snapshot_windows_key import provision_native_policy_verifier_key

    home = tmp_path.resolve() / "outage"
    GuardStore(home, prime_policy_integrity=False, allow_system_keyring=False)
    provision_native_policy_verifier_key(home, bytes(range(32)))
    payload: dict[str, object] = {
        "event": " ",
        "hook_event_name": "post_toolcall",
        "tool_input": {"output": "x" * (4 * 1024 * 1024)},
    }
    try:
        frame = outage_request(payload, False)
        frame.update(harness="codex", include_structured_outage=False)

        def forward(step) -> dict[str, object]:
            assert step["op"] == "resident"
            assert step["params"] == {
                "payload": {"event": " ", "hook_event_name": "post_toolcall"},
                "record_post_tool_activity": False,
            }
            document = native_unavailable_event_response(
                step["kind"], step["harness"], guard_home=home, **step["params"]
            )
            assert document
            return {"ok": True, "value": document}

        resident = edge_projection({"outage": "PostToolUse", "fallback": frame}, None, None, forward)
        standalone = _standalone_outage(payload)
        assert resident and standalone
        assert resident["event_name"] == standalone["event_name"] == "PostToolUse"
        assert resident["response"] == standalone["response"]
        assert resident["activity_recorded"] is False
        if os.environ["HOL_GUARD_MCP_RUNTIME_KIND"] == "current":
            assert resident["post_tool_activity_pending"] is True
        else:
            assert "post_tool_activity_pending" not in resident
        # A mismatched identity must stop even if its response was lost.
        del resident["response"]
        mismatch = render_outage(
            expected_event="PreToolUse",
            resident=lambda: resident,
            standalone=lambda: _standalone_outage({"event": "PreToolUse"}),
        )
        assert mismatch == {}
        retry = render_outage(expected_event="PostToolUse", resident=lambda: resident, standalone=lambda: standalone)
        assert retry == standalone
    finally:
        close_native_residents(home)


def test_installed_standalone_watch_is_bound_to_pre_tool() -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker_unavailable import render_outage
    from codex_plugin_scanner.guard.native_hook_availability import offline_availability

    protocol = offline_availability()["outage_protocol"]
    for event, requested, action in (
        ("PreToolUse", True, "warn"),
        ("UserPromptSubmit", True, "block"),
        ("PostToolUse", True, "allow"),
        ("PreToolUse", False, "block"),
    ):
        fields = protocol["watch_fields"][int(requested)].get(event, {})
        reply = render_outage(
            expected_event=event,
            resident=lambda: None,
            standalone=lambda event=event, fields=fields: _standalone_outage({"hook_event_name": event}, **fields),
        )
        assert reply["event_name"] == event
        assert reply["watch_continue"] is (requested and event == "PreToolUse")
        response = reply["response"]
        assert isinstance(response, dict) and response["policy_action"] == action


def test_installed_hook_observations_match_real_current_and_previous_push(tmp_path, monkeypatch):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert "codex_plugin_scanner/guard/native_policy_snapshot_direct_lane_hook_state.py" not in archive.namelist()
        for filename in (
            "guard/contracts/hook-fail-closed-envelopes.v1.json",
            "guard/native_hook_availability.py",
            "guard/contracts/hook-offline-availability.v1.json",
            "guard/native_policy_snapshot_direct_lane.py",
            "guard/native_policy_publisher_transitions.py",
            "guard/native_policy_snapshot_codec.py",
            "guard/native_policy_snapshot_publication.py",
            "guard/native_policy_snapshot_publisher_transport.py",
        ):
            assert (package / filename).read_bytes() == archive.read(f"codex_plugin_scanner/{filename}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    pinned = Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    assert status.identity.path == pinned
    current = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"] == "current"
    features = set(status.capabilities.features)
    if current:
        assert status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
        assert transitions.OBSERVATIONS["feature"] in features
        from codex_plugin_scanner.guard.native_hook_availability import offline_availability

        for kind, packaged in (
            ("review_pause_delivery", PAUSE_DELIVERY),
            ("offline_availability", offline_availability()),
        ):
            projected = subprocess.run(
                [str(pinned), "hook-unavailable-event", "--stdin"],
                input=json.dumps({"kind": kind}).encode(),
                capture_output=True,
                check=True,
                timeout=15,
            )
            # Compare JSON types exactly, including boolean delivery flags.
            assert json.dumps(json.loads(projected.stdout), sort_keys=True) == json.dumps(packaged, sort_keys=True)
    else:
        assert os.environ["HOL_GUARD_MCP_RUNTIME_KIND"] == "previous"
        assert status.capabilities.build_sha == _PREVIOUS_SOURCE
        prior, _ = _manifest_for_bundled_identity(status.identity, expected_package_version="3.62.0")
        assert prior is not None and prior.source_sha == _PREVIOUS_SOURCE
        assert transitions.OBSERVATIONS["feature"] not in features

    # The prior runtime understands availability but returns only event facts.
    # Recover the route from the installed helper without changing the resident.
    route_home = tmp_path / "route-guard"
    GuardStore(route_home, prime_policy_integrity=False, allow_system_keyring=False)
    try:
        route = native_worker_dispatch(
            {"hook_event_name": "PreToolUse", "tool_name": "bash"},
            default="omp",
            harness="omp",
            event=None,
            guard_home=route_home,
            home_dir=tmp_path,
            workspace=None,
            binding=lambda: None,
            deadline=time.monotonic() + 15,
        )
        assert (route["event"], route["route"], route.get("response")) == ("PreToolUse", "hook_review", None)
        assert native_runtime_status().identity == status.identity
    finally:
        close_native_residents()

    selected_runtime = business._selected_runtime
    helper_calls = []

    def traced_selection(**kwargs):
        answer = selected_runtime(**kwargs)
        assert answer.identity is not None and answer.identity.path == pinned
        helper_calls.append(answer.identity.path)
        return answer

    monkeypatch.setattr(business, "_selected_runtime", traced_selection)
    workspace = tmp_path.resolve()
    synthetic_master = bytes(range(32))
    for valid in (True, False):
        home = tmp_path / ("valid-guard" if valid else "invalid-guard")
        # Initialize the real owner's private state directory without asking
        # any OS credential backend to mint a key. Publication uses only the
        # synthetic test master and the selected native verifier provisioner.
        GuardStore(home, prime_policy_integrity=False, allow_system_keyring=False)
        fields: _HookFields = {
            "home_dir": str(workspace) if valid else "relative",
            "harness_postures": {"codex": "watch" if valid else "unsupported"},
            "local_cli_block_rules": True,
            "evidence_drain": False,
            "contained_sink_command": [str(workspace / "synthetic-entry") if valid else "relative"],
            "integrity_key": (synthetic_master, "synthetic-id" if valid else "bad\x00id"),
        }
        observations = direct_lane_observations(inputs=(), workspaces=(workspace,))
        assert observations is not None
        old_base = direct_lane_binding(observations)
        assert old_base is not None
        expected = direct_lane.with_direct_hook_state(old_base, **fields)
        assert expected is not None and expected["local_cli_block_rules"] is True
        assert "connector_setup_notice" not in expected and "resident_activity" not in expected
        optional = {"home_dir", "harness_postures", "contained_sink_command", "integrity_key_b64", "integrity_key_id"}
        assert optional.intersection(expected) == (optional if valid else set())
        base = observations if DIRECT_LANE_OBSERVATIONS_FEATURE in features else old_base
        observed = direct_lane.with_direct_hook_state(base, features=features, **fields)
        # An inherited binding must not carry a prior publisher's capabilities.
        stale = {**base, "home_dir": "relative", "connector_setup_notice": True, "resident_activity": True}
        assert direct_lane.with_direct_hook_state(stale, features=features, **fields) == expected
        for notice, activity in ((True, False), (False, True), (True, True)):
            advertised = direct_lane.with_direct_hook_state(
                base, features=features, connector_setup_notice=notice, resident_activity=activity, **fields
            )
            assert advertised is not None
            assert advertised.get("connector_setup_notice") is (True if notice else None)
            assert advertised.get("resident_activity") is (True if activity else None)
        pushes = []

        def client(*, _pushes=pushes, **kwargs):
            assert Path(kwargs["executable"]).resolve() == pinned
            push = json.loads(kwargs["payload"])["request"]
            _pushes.append(push.get("direct_lane"))
            return native_resident_client_request(**kwargs)

        try:
            snapshot, generation = _publish_snapshot_v3(
                publisher=SimpleNamespace(guard_home=home, _wall_clock=time.time),
                identity=status.identity,
                capabilities=status.capabilities,
                config=_CONFIG,
                command_extensions=None,
                master_key=synthetic_master,
                client=client,
                renew_after_generation=None,
                direct_lane=observed,
            )
            published = snapshot["generation"]
            assert type(published) is int and published > 0 and generation > 0
            assert pushes and all(binding == expected for binding in pushes)
            # No active evidence drain or hook is advertised by this test.
            assert all(binding["evidence_drain"] is False for binding in pushes)
            if valid:
                _check_binding_delivery(home)
        finally:
            close_native_residents(home)
    assert helper_calls and all(path == pinned for path in helper_calls)


def test_installed_combined_extension_requires_exact_source(tmp_path: Path) -> None:
    for variant in ("active", "previous"):
        _check_combined_extension(tmp_path / variant, variant)


def _check_combined_extension(tmp_path: Path, variant: str) -> None:
    from codex_plugin_scanner.guard.harness_context import HarnessContext
    from codex_plugin_scanner.guard.native_extension import extension_source, legacy_omp_extension_is_verified
    from codex_plugin_scanner.guard.native_harness_install_ops import uninstall
    from codex_plugin_scanner.guard.native_owned import owner_request

    context = HarnessContext(home_dir=tmp_path, guard_home=tmp_path / ".hol-guard", workspace_dir=None)
    settings = tmp_path / ".omp" / "agent" / "settings.json"
    extension = settings.parent / "extensions" / "hol-guard.ts"
    extension.parent.mkdir(parents=True)
    installed: dict[str, object] = {
        "active": True,
        "manifest": {"config_path": str(tmp_path / ".pi" / "agent" / "extensions" / extension.name)},
    }
    source = extension_source("pi", context, variant=variant, config_path=settings)
    sources = [source]
    if sys.platform == "win32" and os.environ["HOL_GUARD_MCP_RUNTIME_KIND"] == "current":
        assert "windows_process_lease" in source
        sources.append(
            source.replace("guard.native_process_stop_scope", "guard.codex_hook_windows_job").replace(
                "windows_process_lease", "assign_current_process_to_windows_hook_job"
            )
        )
        if variant == "previous":
            # The actual 3.62/3.63 previous launcher used the old import and
            # positional JSON config, not merely the old Job Object helper.
            historical = sources[-1]
            assert "guard.cli.runtime_forward import run_stored_command" in historical
            assert "run_stored_command(['__guard-bounded-hook',json.dumps(config)])" in historical
            sources.append(
                historical.replace(
                    "guard.cli.runtime_forward import run_stored_command",
                    "guard.bounded_cli_hook_bridge import main_from_argv",
                ).replace(
                    "run_stored_command(['__guard-bounded-hook',json.dumps(config)])",
                    "main_from_argv([json.dumps(config)])",
                )
            )

    def remove_pi() -> None:
        owner = owner_request(context.guard_home, actor="adapter.pi.adapter_uninstall")
        assert uninstall("pi", context, owner=owner)["active"] is False

    for candidate in sources:
        settings.write_text(json.dumps({"extensions": [str(extension)]}), encoding="utf-8")
        extension.write_bytes(candidate.encode())
        assert legacy_omp_extension_is_verified(context, installed)
        extension.write_bytes(candidate.encode() + b" ")
        assert not legacy_omp_extension_is_verified(context, installed)
        remove_pi()
        assert extension.read_bytes() == candidate.encode() + b" "
        assert json.loads(settings.read_text(encoding="utf-8"))["extensions"] == [str(extension)]
        extension.write_bytes(candidate.encode())
        remove_pi()
        assert not extension.exists()
        assert "extensions" not in json.loads(settings.read_text(encoding="utf-8"))


def test_installed_hook_job_retires_descendant_on_owner_loss(tmp_path: Path) -> None:
    """Observe the live holder and child through the same handles before and after owner loss."""
    if sys.platform != "win32":
        pytest.skip("Windows Job Object lifetime")
    for entry in ("current", "stored"):
        directory = tmp_path / entry
        directory.mkdir()
        _check_windows_job_owner_loss(directory, entry)


def _check_windows_job_owner_loss(tmp_path: Path, entry: str) -> None:
    import _winapi

    owner = """
import json, os, subprocess, sys, time
from pathlib import Path
from codex_plugin_scanner.guard.native_runtime import native_runtime_status

if sys.argv[1] == "stored":
    from codex_plugin_scanner.guard.codex_hook_windows_job import assign_current_process_to_windows_hook_job
    holder = assign_current_process_to_windows_hook_job()
status = native_runtime_status()
assert status.compatible and status.identity
assert status.identity.path == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
if sys.argv[1] == "current":
    from codex_plugin_scanner.guard.native_process_stop_scope import windows_process_lease
    holder = windows_process_lease(verified_runtime=status.identity)
child = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)"])
Path("pending").write_text(json.dumps([holder.pid, child.pid]))
Path("pending").replace("started")
time.sleep(60)
"""
    marker = tmp_path / "started"
    handles = []
    with subprocess.Popen([sys.executable, "-I", "-c", owner, entry], cwd=tmp_path) as process:
        try:
            deadline = time.monotonic() + 30
            while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            assert marker.is_file() and process.poll() is None
            holder, child = json.loads(marker.read_text())
            for pid in (holder, child):
                handle = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
                handles.append(handle)
                assert _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT
            process.kill()
            process.wait(timeout=5)
            for handle in handles:
                assert _winapi.WaitForSingleObject(handle, 5000) == _winapi.WAIT_OBJECT_0
        finally:
            if process.poll() is None:
                process.kill()
            for handle in handles:
                _winapi.CloseHandle(handle)


def test_installed_library_refuses_invalid_review_and_workspace(tmp_path: Path) -> None:
    from tests.installed_library_upgrade_support import check_library_upgrade

    check_library_upgrade(tmp_path)


def test_installed_retained_bounded_hook_entrypoints(tmp_path: Path) -> None:
    from tests.installed_retained_bounded_hook_support import check_retained_bounded_hook_entrypoints

    check_retained_bounded_hook_entrypoints(tmp_path)


def test_installed_live_lookup_is_bound_and_does_not_spend(tmp_path: Path) -> None:
    from tests.test_native_review_reuse_fail_closed import _claim_result, _record_once, _resolved_allow

    store = GuardStore(tmp_path / "guard-home")
    _record_once(store, tmp_path)
    assert _claim_result(store, tmp_path, claim=False, claimed_approval_request_id="another-request") is None
    assert _claim_result(store, tmp_path, claim=False) == "allowed"
    assert _claim_result(store, tmp_path, claim=False) == "allowed"
    _resolved_allow(store, str(tmp_path), action="block")
    assert _claim_result(store, tmp_path, claim=False) == "blocked"


def test_contained_failure_survives_writer_upgrade_once(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.cli.contained_failure_note import record_contained_failure
    from codex_plugin_scanner.guard.native_runtime import native_bundled_helper_status
    from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient

    home = tmp_path.resolve() / "failure"
    bundled = native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert bundled.compatible and bundled.identity and bundled.manifest
    selected = native_runtime_status()
    assert selected.identity
    assert selected.identity.path.resolve() == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    store = GuardStore(home)
    writer = ResidentEvidenceClient(store=store)
    try:
        assert writer.start()
        record_contained_failure(
            store,
            harness="omp",
            receipt={"required_execution_profile": "pytest-v1"},
            reason_code="upgrade_check",
            exit_code=126,
            payload=None,
            diagnosis={"cause": "resident_not_ready"},
        )
        assert native_runtime_status().identity == selected.identity
        assert writer.stop(timeout_seconds=5)
    finally:
        close_native_residents(home)

    # Open the same store twice in fresh processes. The first writer must
    # collect any saved event and the second must not record it again.
    reopen = """
import json, sqlite3, sys
from pathlib import Path
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient
from codex_plugin_scanner.guard.store import GuardStore
home = Path(sys.argv[1])
writer = ResidentEvidenceClient(store=GuardStore(home))
try:
    assert writer.start()
    assert writer.stop(timeout_seconds=5)
    with sqlite3.connect((home / "guard.db").as_uri() + "?mode=ro", uri=True) as db:
        row, = db.execute("select payload_json from guard_events where event_name='contained_run_failed'")
        event = json.loads(row[0])
        assert event["reason_code"] == "upgrade_check" and event["cause"] == "resident_not_ready"
finally:
    close_native_residents(home)
"""
    for _ in range(2):
        subprocess.run(
            [sys.executable, "-I", "-c", reopen, str(home)],
            env={**os.environ, "HOL_GUARD_HOME": str(home), "HOL_GUARD_NATIVE_BINARY": str(bundled.identity.path)},
            cwd=tmp_path,
            timeout=45,
            check=True,
        )
