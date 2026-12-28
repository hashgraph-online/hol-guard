"""Real installed current/prior catalog presentation without executing a target."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.runtime import local_cli_help
from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand, merge_discovered_commands
from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.native_route_unpinned,
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _selected_identity(kind: str) -> tuple[Path, str, str]:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        path = Path(local_cli_help.__file__).resolve()
        assert path.is_relative_to(package)
        relative = path.relative_to(package).as_posix()
        assert path.read_bytes() == archive.read("codex_plugin_scanner/" + relative)
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    digest = hashlib.sha256()
    with expected.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == identity.sha256
    assert "local-cli-discover-v1" in caps.features
    new_feature = local_cli_help.LOCAL_CLI_CATALOG_PRESENTATION_FEATURE
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    candidate = (package / "_native" / runtime_name).resolve()
    if kind == "current":
        assert new_feature in caps.features
        assert expected == candidate
        assert status.manifest and identity.sha256 == status.manifest.runtime_sha256 == bundled["runtime_sha256"]
        assert caps.build_sha == status.manifest.source_sha == bundled["source_sha"]
    else:
        assert kind == "previous" and expected != candidate
        assert new_feature not in caps.features
        assert caps.build_sha == _PREVIOUS_SOURCE
        manifest, _ = _manifest_for_bundled_identity(identity, expected_package_version="3.62.0")
        assert manifest and manifest.source_sha == _PREVIOUS_SOURCE and manifest.runtime_sha256 == identity.sha256
        platform = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (manifest.target, manifest.platform_tag, caps.target) == platform[sys.platform]
    return identity.path.resolve(), identity.sha256, caps.build_sha


def test_installed_catalog_presentation_uses_the_selected_peer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kind = os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    calls: list[str] = []

    def legacy_merge(name: str, commands: tuple[LocalCliCommand, ...]) -> tuple[LocalCliCommand, ...]:
        calls.append(name)
        return merge_discovered_commands(name, commands)

    monkeypatch.setattr(local_cli_help, "merge_discovered_commands", legacy_merge)
    # The source scanner can read this script but has no help handler to probe.
    # If a regression executes the synthetic target, its sentinel exposes it.
    script = tmp_path / "catalog-source.py"
    sentinel = script.with_suffix(".executed")
    script.write_text(
        'from pathlib import Path\nPath(__file__).with_suffix(".executed").write_text("unexpected")\n',
        encoding="utf-8",
    )
    identity = UnlistedCliIdentity("local-cli.catalog", "catalog", "script", "a" * 64, "catalog")
    argv = (sys.executable, str(script), "--help")
    commands, status = local_cli_help.discover_local_cli_commands(identity, argv)
    assert status == "empty"
    assert commands == merge_discovered_commands("catalog", ())
    assert not sentinel.exists()

    # Static commented usage is read without running the script, including a
    # nonempty command catalog. Each row and the synthetic root/other must agree.
    script.write_text(
        "# Commands:\n#   deploy  Deploy example\n#   preview  Preview example\n"
        'from pathlib import Path\nPath(__file__).with_suffix(".executed").write_text("unexpected")\n',
        encoding="utf-8",
    )
    raw = (
        LocalCliCommand("deploy", "deploy", "deploy", "Deploy example"),
        LocalCliCommand("preview", "preview", "preview", "Preview example"),
    )
    commands, status = local_cli_help.discover_local_cli_commands(identity, argv)
    assert status == "ok"
    assert commands == merge_discovered_commands("catalog", raw)
    assert not sentinel.exists()
    assert calls == ([] if kind == "current" else ["catalog", "catalog"])
    assert _selected_identity(kind) == selected


@pytest.mark.parametrize(
    "synthetic_library",
    [
        pytest.param(True, id="selected-native-edge-synthetic-library"),
        pytest.param(
            False,
            id=(
                "previous-incompatible-policy-unix"
                if os.environ.get("HOL_GUARD_LIFECYCLE_SCENARIO_RUNTIME_KIND") == "previous"
                else "real-evaluator-unix"
            ),
            marks=pytest.mark.skipif(
                sys.platform == "win32",
                reason="the production cold inspection fixture exceeds the existing 5s budget on Windows",
            ),
        ),
    ],
)
def test_installed_inspection_display_uses_the_existing_selected_replies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, synthetic_library: bool
) -> None:
    import io
    import time
    import urllib.error
    import urllib.parse
    import urllib.request
    from unittest.mock import Mock

    from ci.guard_daemon_harness import GuardDaemonServer
    from ci.native_daemon_harness import NativeGuardDaemon
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.cli import command_inspection_client, render
    from codex_plugin_scanner.guard.cli import render_command_inspection_plan as plan
    from codex_plugin_scanner.guard.cli.inspection_presentation_wire import (
        DISPLAY_FEATURE,
        DISPLAY_OFFER_FIELD,
        DISPLAY_PLAN_FIELD,
        InspectionPresentation,
    )
    from codex_plugin_scanner.guard.native_daemon_client import (
        GuardSurfaceDaemonClient,
        read_guard_health_details,
    )
    from codex_plugin_scanner.guard.store import GuardStore

    kind = os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    current = kind == "current"
    status = native_runtime_status()
    assert status.capabilities is not None
    assert (DISPLAY_FEATURE in status.capabilities.features) is current
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    wheel = Path(os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        for relative in (
            "guard/cli/command_inspection_client.py",
            "guard/cli/inspection_presentation_wire.py",
            "guard/cli/render_command_inspection_plan.py",
            "guard/cli/extension_builder_cloud.py",
            "guard/cli/render.py",
        ):
            assert (package / relative).read_bytes() == archive.read("codex_plugin_scanner/" + relative)
        bundled_manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))

    if not synthetic_library and not current:
        # The previous binary is deliberately selected with this installed
        # candidate package, not a wholly previous installation. Verify both
        # compiled catalogs using signed-manifest-bound executable identities;
        # a mismatched policy generation cannot yield a real safe verdict.
        bundled = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 30.0)
        assert bundled.available and bundled.compatible and bundled.identity and bundled.capabilities
        assert bundled.manifest is not None
        assert bundled.identity.sha256 == bundled.manifest.runtime_sha256 == bundled_manifest["runtime_sha256"]
        assert bundled.capabilities.build_sha == bundled.manifest.source_sha == bundled_manifest["source_sha"]
        assert bundled.identity.path.resolve() != selected[0]
        previous_catalog = status.capabilities.catalog_digest
        current_catalog = bundled.capabilities.catalog_digest
        assert all(
            len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)
            for digest in (previous_catalog, current_catalog)
        )
        assert previous_catalog != current_catalog
        assert _selected_identity(kind) == selected

    # Only a synthetic home and loopback daemon; no real target or account.
    home = tmp_path / "inspection-home"
    workspace = home / "workspace"
    workspace.mkdir(parents=True)
    guard_home = home / "guard"
    monkeypatch.setenv("HOL_GUARD_TEST_KEYRING_FILE", str(home / "synthetic-keyring.json"))
    store = GuardStore(guard_home, prime_policy_integrity=False, allow_system_keyring=False)

    assert render._RICH_AVAILABLE is True
    actual_rich, actual_plain = plan.rich_text, plan.plain_text
    rendered = []

    def observe_rich(*args, **kwargs):
        rendered.append("rich")
        return actual_rich(*args, **kwargs)

    def observe_plain(*args, **kwargs):
        rendered.append("plain")
        return actual_plain(*args, **kwargs)

    monkeypatch.setattr(plan, "rich_text", observe_rich)
    monkeypatch.setattr(plan, "plain_text", observe_plain)

    def assert_render(payload, attachment):
        # Use real installed Rich, then the actual plain renderer selected on
        # a host without Rich. Both must enter the planned path on current,
        # rather than silently passing parity via the legacy fallback.
        for rich_available, as_json in ((True, False), (False, False), (True, True)):
            with monkeypatch.context() as output_mode:
                output_mode.setattr(render, "_RICH_AVAILABLE", rich_available)
                rendered.clear()
                old, new = io.StringIO(), io.StringIO()
                render.emit_guard_payload("command-inspection", payload, as_json, old)
                assert not rendered
                render.emit_guard_payload(
                    "command-inspection",
                    payload,
                    as_json,
                    new,
                    inspection_presentation=attachment,
                )
                expected = []
                if current and not as_json and rich_available:
                    expected = ["rich"]
                elif current and not as_json:
                    expected = ["plain"]
                assert rendered == expected
                assert old.getvalue() == new.getvalue()
                assert DISPLAY_PLAN_FIELD not in new.getvalue() and DISPLAY_OFFER_FIELD not in new.getvalue()

    # Both parameters use the actual installed selected Rust daemon and
    # native transport. The existing HTTP test harness injects only the
    # library's response, avoiding the cold evaluator's separate startup
    # cost. Linux and macOS also run the unmodified production library end to end.
    body = {"command": "echo synthetic-inspection", "cwd": str(workspace), "home_dir": str(home)}
    inspector = None
    if synthetic_library:
        monkeypatch.setattr(
            "codex_plugin_scanner.guard.extension_control_host.ExtensionControlHost._enroll_authority_by_default",
            lambda _server: None,
        )
        daemon = GuardDaemonServer(store, home_dir=home)
        fixture_body = {
            "status": "review",
            "minimum_action": "block",
            "command": body["command"],
            "classification": {"reason": "Synthetic review is required"},
            "rules": [{"rule_id": "synthetic.rule"}],
            "side_effects": "none",
        }
        if current:
            # The phase-aware client requires the full historical public
            # inspection DTO, even when this synthetic old library does not
            # offer the terminal marker. Leave the prior-runtime body intact.
            fixture_body.update(
                {
                    "schema_version": 2,
                    "classification": {
                        "matched": True,
                        "explicitly_benign": False,
                        "action_class": None,
                        "reason": "Synthetic review is required",
                        "normalized_command": body["command"],
                        "wrapper_chain": [],
                    },
                    "risk_classes": [],
                    "signals": [],
                    "extensions": [],
                    "trace": [],
                    "controlling_rule_id": "synthetic.rule",
                    "command_model": {"normalized_text": body["command"]},
                    "policy_evaluation": "not_run",
                }
            )
        inspector = Mock(return_value=fixture_body)
    else:
        from ci.native_runtime.probe_installed_native_extensions import provision

        # Enroll only this disposable, previously empty home with the existing
        # installed test fixture's real generated authority key and revision.
        provision(store)
        daemon = NativeGuardDaemon(store, home_dir=home)

    try:
        if inspector is not None:

            def old_worker_body(payload, *, offer):
                from codex_plugin_scanner.guard.runtime.command_inspection_terminal_wire import VERSION

                assert current and offer == VERSION
                return inspector(payload)

            # Keep the old body-only producer as a compatibility control for the
            # current edge. A separate terminal test observes the real producer.
            daemon._server.extension_control_api.inspect_command = inspector
            daemon._server.extension_control_api.inspect_command_terminal = old_worker_body
        daemon.start()
        # Wait for the optional hook worker to settle, then verify the live
        # daemon's own authenticated identity (not optional warm-up success).
        daemon.wait_for_hook_worker()
        url = f"http://127.0.0.1:{daemon.port}"
        auth = daemon.auth_token
        details = read_guard_health_details(url, auth, timeout=5.0)
        assert details is not None and details["ok"] is True
        pid = daemon.native_pid if synthetic_library else daemon.pid
        assert details["pid"] == pid
        assert Path(str(details["guard_home"])).resolve() == guard_home.resolve()

        client = GuardSurfaceDaemonClient(url, auth)
        if inspector is None:
            # Require the actual authenticated production control view before
            # asking the worker to publish the workspace policy.
            # This read-only setup has the same bounded readiness allowance
            # as workspace publication, not the measured inspection deadline.
            controls = client._get("/v1/extension-controls/effective", timeout=30.0)
            assert controls.get("health") == "protected"
            assert isinstance(controls.get("revision"), int)
            assert isinstance(controls.get("catalog_digest"), str)
            # The production daemon's hook warm-up only builds the worker.
            # Register this exact synthetic workspace through the same
            # authenticated readiness route that a session uses before a
            # timed hook, and require the actual native acknowledgement.
            query = urllib.parse.urlencode({"guard-home": guard_home, "workspace": workspace})
            incoming = urllib.request.Request(
                f"{url}/v1/hooks/omp/readiness?{query}",
                data=b"{}",
                headers={"Content-Type": "application/json", "X-Guard-Token": auth},
                method="POST",
            )
            # The first native readiness call can consume the full 60-second
            # server budget. Allow the response to reach this fixture without
            # extending the separate five-second inspection offer below.
            readiness_timeout = 70.0
            if current:
                with urllib.request.urlopen(incoming, timeout=readiness_timeout) as answer:
                    assert answer.status == 200
                    readiness = json.load(answer)
                assert isinstance(readiness, dict)
                assert readiness.get("ready") is True
                assert readiness.get("native_required") is True
                assert readiness.get("native_route") == "native_resident"
                assert readiness.get("workspace_acknowledged") is True
                assert readiness.get("worker_ready") is True
            else:
                # The exact older compiled catalog cannot acknowledge this
                # current installed package's policy. Require its real refusal
                # rather than treating a protected control view as publication.
                with (
                    pytest.raises(urllib.error.HTTPError) as refused,
                    urllib.request.urlopen(incoming, timeout=readiness_timeout),
                ):
                    pass
                with refused.value as response:
                    assert response.code == 503
                    assert json.loads(response.read(4097)) == {
                        "ready": False,
                        "reason_code": "native_policy_not_ready",
                    }
            # An acknowledged publication still does not excuse an absent
            # authenticated extension-control snapshot in the evaluator.
            published_controls = client._get("/v1/extension-controls/effective", timeout=30.0)
            assert published_controls.get("health") == "protected"
            assert published_controls["revision"] == controls["revision"]
            assert published_controls["catalog_digest"] == controls["catalog_digest"]
            assert _selected_identity(kind) == selected
        attachment = InspectionPresentation("test")
        request = attachment.inspect_offer(body, 5.0)
        assert DISPLAY_OFFER_FIELD in request
        received = client.inspect_command(request)
        if inspector is not None:
            # Current edge strips the private offer before the same library
            # call; the prior edge forwards the historical request unchanged.
            inspector.assert_called_once_with(body if current else request)
        assert (DISPLAY_PLAN_FIELD in received) is current
        attachment.take(received)
        assert DISPLAY_PLAN_FIELD not in received and DISPLAY_OFFER_FIELD not in received
        if inspector is not None:
            assert received == fixture_body
        elif current:
            # A display plan over an unavailable result does not prove that
            # the installed production evaluator answered the inspection.
            unavailable = received.get("readiness")
            reason = unavailable.get("reason_code") if isinstance(unavailable, dict) else None
            if reason not in ("native_review_unavailable", "native_evaluation_failed"):
                reason = "unknown"
            assert received["status"] in ("no_match", "review"), f"Production inspection reason: {reason}"
            assert isinstance(received["command_model"], dict) and received["command_model"]
            trace = received["trace"]
            assert isinstance(trace, list)
            steps = {step.get("step") for step in trace if isinstance(step, dict)}
            assert {"canonical-parse", "native-pre-tool-floor"} <= steps
        else:
            # A previous evaluator under the incompatible current catalog
            # remains fail-closed. Its real reply still exercises the exact
            # older display fallback; the independent synthetic case proves
            # successful prior transport and rendering for a valid body.
            assert received["status"] == "native_unavailable"
            assert received["minimum_action"] in ("review", "block")
            unavailable = received.get("readiness")
            assert isinstance(unavailable, dict)
            assert unavailable.get("verdict") == "not_evaluated"
            assert unavailable.get("safe_verdict") is False
        assert received["command"] == body["command"] and received["side_effects"] == "none"
        received["mode"] = "test"
        private = attachment.attachment()
        if current:
            assert private is not None
            nonce, raw, _deadline = private
            assert plan.decode_plan(plan.slots(received), nonce, raw) is not None
        else:
            assert private is None
        assert_render(received, attachment)
    finally:
        daemon.stop()

    # The existing reach helper is called once, using the already selected
    # executable. The prior stable runtime sees the unmodified legacy request.
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("cloud-action", "pack"):
            assert Path(path).resolve() == selected[0]
            request = json.loads(kwargs["input_text"])
            calls.append(request)
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    payload = {"mode": "explain", "status": "no_match", "command": "git status", "classification": {}}
    attachment = InspectionPresentation("explain")
    reach = command_inspection_client.effect_reach("git status", presentation=attachment, inspection_payload=payload)
    payload["effect_reach"] = reach
    assert len(calls) == 1 and calls[0]["command"] == "git status"
    assert (DISPLAY_OFFER_FIELD in calls[0]) is current
    private = attachment.attachment()
    if current:
        assert reach["status"] == "ok" and private is not None
        nonce, raw, _deadline = private
        assert plan.decode_plan(plan.slots(payload), nonce, raw) is not None
    else:
        assert calls == [{"op": "reach", "command": "git status"}]
        assert private is None
    assert_render(payload, attachment)
    assert _selected_identity(kind) == selected


def test_installed_terminal_inspection_uses_one_selected_resident_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.installed_inspection_terminal_support import exercise_installed_terminal

    kind = os.environ["HOL_GUARD_LIFECYCLE_SCENARIO_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    exercise_installed_terminal(tmp_path, monkeypatch, current=kind == "current", selected=selected)
    assert _selected_identity(kind) == selected
