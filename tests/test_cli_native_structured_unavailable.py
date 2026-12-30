"""CLI native-unavailable presentation for managed structured destinations."""

from __future__ import annotations

import argparse
import io
import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_hook_render
from codex_plugin_scanner.guard.cli import commands_hook_native_authority as authority
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable
from codex_plugin_scanner.guard.hook_review.hook_worker_native import HookWorkerNativeMixin
from codex_plugin_scanner.guard.native_payload_facts import CliAdmission
from codex_plugin_scanner.guard.store import GuardStore
from tests.structured_output_mediation_support import OUTAGE_WITHHOLD


@pytest.mark.usefixtures("native_hook_force")
def test_native_cli_missing_worker_applies_the_resident_outage_projection(
    monkeypatch: pytest.MonkeyPatch, _native_context_home: Path
) -> None:
    def unexpected_fallback(*_args: object, **_kwargs: object) -> None:
        pytest.fail("the resident already resolved the destination")

    monkeypatch.setattr(hook_worker_unavailable, "native_render_cli", unexpected_fallback)
    response = authority._unavailable_cli_response(
        "pi-agent",
        "PostToolUse",
        "native_hook_worker_unavailable",
        guard_home=_native_context_home,
    )
    assert response["structured_content_mediation"] == {
        "schema": "guard-structured-content-mediation.v1",
        "action": "withhold",
        "reason_code": "structured_native_edge_unavailable",
    }
    assert "structured_outage" not in response


def test_cli_missing_worker_withholds_with_an_earlier_resident(monkeypatch: pytest.MonkeyPatch) -> None:
    def render(kind: str, harness: str, params: dict[str, object], **_kwargs: object):
        assert kind == "availability_response"
        assert harness == "oh-my-pi"
        assert params["missing_worker"] is True
        return "document", {"policy_action": "allow", "reason_code": params["reason_code"]}

    monkeypatch.setattr(native_hook_render, "native_render_cli", render)
    response = authority._unavailable_cli_response("oh-my-pi", "PostToolUse", "native_hook_worker_unavailable")
    assert response["reason_code"] == "native_hook_worker_unavailable"
    assert response["structured_content_mediation"] == {
        "schema": "guard-structured-content-mediation.v1",
        "action": "withhold",
        "reason_code": "structured_native_edge_unavailable",
    }


@dataclass
class _Args(argparse.Namespace):
    harness: str
    json: bool = True


class _OverlayWorker(HookWorkerNativeMixin):
    def review_http_payload(self, **_kwargs: object) -> dict[str, object]:
        raise RuntimeError("injected native failure")


@pytest.mark.usefixtures("native_hook_force")
def test_worker_failure_delivers_one_native_response(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, _native_context_home: Path
) -> None:
    monkeypatch.setattr(authority, "native_hook_direct", lambda **_kwargs: None)
    monkeypatch.setattr(authority, "ResidentEvidenceClient", lambda **_kwargs: None)
    monkeypatch.setattr(authority, "HookWorker", lambda **_kwargs: _OverlayWorker())
    monkeypatch.setattr(authority, "_unavailable_cli_response", lambda *a, **kw: pytest.fail("second render"))
    response = authority.try_native_hook_authority(
        payload={"hook_event_name": "PostToolUse"},
        harness="pi",
        home_dir=tmp_path,
        guard_home=_native_context_home,
        workspace=None,
        store=GuardStore(_native_context_home),
        event_name="PostToolUse",
    )
    assert response["decision"] == "allow"
    assert response["reason_code"] == "native_hook_worker_exception"
    assert response["structured_content_mediation"]["action"] == "withhold"


def test_packaged_replies_match_resident_through_config_recovery(
    live_hook_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard.native_resident_client import close_native_residents
    from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient

    home = live_hook_root / "guard"
    workspace = live_hook_root / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("HOME", str(live_hook_root))
    monkeypatch.setenv("HOL_GUARD_HOME", str(home))
    client = ResidentEvidenceClient(store=GuardStore(home))
    config = workspace / ".hol-guard.toml"
    replies = authority.OFFLINE_AVAILABILITY["cli_worker"]["legacy"]["PostToolUse"]
    assert set(replies) == {"pi", "omp", "pi-agent", "pi-coding-agent", "oh-my-pi"}
    try:
        assert client.start()
        for restricted in (False, True, False):
            if restricted:
                config.write_text("[broken", encoding="utf-8")
            else:
                config.unlink(missing_ok=True)
            for harness, pair in replies.items():
                params = {"event_name": "PostToolUse", "workspace": str(workspace)}
                answer = native_hook_render.native_render_cli("cli_worker_failure", harness, params, guard_home=home)
                assert answer is not None and answer[0] == "document"
                assert answer[1] == pair[int(restricted)]
                assert isinstance(answer[1], dict)
                assert ("structured_content_mediation" in answer[1]) == restricted
    finally:
        client.stop(timeout_seconds=6)
        close_native_residents(home)


def test_legacy_destination_check_expires_before_delivery(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(authority, "native_hook_direct", lambda **kw: None)
    monkeypatch.setattr(authority, "ResidentEvidenceClient", lambda **kw: None)
    monkeypatch.setattr(authority, "HookWorker", lambda **kw: _OverlayWorker())
    monkeypatch.setattr(authority, "native_render_cli", lambda *args, **kw: None)
    monkeypatch.setattr(authority, "structured_outage_overlay", lambda **kw: {})
    monkeypatch.setattr(authority, "availability_harness_response", lambda **kw: pytest.fail("second render"))
    response = authority.try_native_hook_authority(
        payload={"hook_event_name": "PostToolUse"},
        harness="omp",
        event_name="PostToolUse",
        home_dir=tmp_path,
        guard_home=tmp_path / "guard",
        store=GuardStore(tmp_path / "guard"),
        workspace=tmp_path,
        deadline=0.0,
    )
    assert response["structured_content_mediation"]["action"] == "withhold"
    assert "receipt" not in response


def _emit_unavailable(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    harness: str,
    event_name: str,
    destination_required: bool,
) -> tuple[dict[str, object], int]:
    def render_outage(kind: str, requested_harness: str, params: dict[str, object], **_kwargs: object):
        assert kind == "structured_outage"
        assert requested_harness == harness
        assert params["event_name"] == event_name
        if destination_required:
            return "document", OUTAGE_WITHHOLD, "active"
        return "document", {}, "absent_config_checked"

    monkeypatch.setattr(authority, "ResidentEvidenceClient", lambda **_kwargs: None)
    monkeypatch.setattr(authority, "HookWorker", lambda **_kwargs: _OverlayWorker())
    monkeypatch.setattr(hook_worker_unavailable, "native_render_cli", render_outage)
    # An earlier resident only exposes the separate structured_outage operation.
    monkeypatch.setattr(authority, "native_render_cli", lambda *a, **kw: None)
    context = HarnessContext(
        home_dir=tmp_path / "home",
        workspace_dir=tmp_path / "workspace",
        guard_home=tmp_path / "guard-home",
    )
    output = io.StringIO()
    rc = authority.route_native_hook(
        _Args(harness=harness),
        context=context,
        payload={"hook_event_name": event_name},
        runtime_workspace=context.workspace_dir,
        store=GuardStore(context.guard_home),
        output_stream=output,
    )
    response = json.loads(output.getvalue())
    assert isinstance(response, dict)
    return response, rc


@pytest.mark.parametrize("harness", ["pi", "omp"])
def test_cli_native_unavailable_withholds_managed_posttool_destination(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    harness: str,
) -> None:
    response, rc = _emit_unavailable(
        monkeypatch,
        tmp_path,
        harness=harness,
        event_name="PostToolUse",
        destination_required=True,
    )

    # PostToolUse unavailability is an allow envelope; rc mirrors verdict -> 0.
    assert rc == 0
    assert response["decision"] == "allow"
    assert response["policy_action"] == "allow"
    assert response["reason_code"] == "native_hook_worker_exception"
    assert response["structured_content_mediation"] == {
        "schema": "guard-structured-content-mediation.v1",
        "action": "withhold",
        "reason_code": "structured_native_edge_unavailable",
    }
    assert "receipt" not in response
    mediation = response["structured_content_mediation"]
    assert isinstance(mediation, dict) and "native_decision_id" not in mediation


@pytest.mark.parametrize("harness", ["pi", "omp"])
@pytest.mark.parametrize(
    ("failure", "reason_code"),
    [
        ("worker_construction", "native_hook_worker_exception"),
        ("admission_unavailable", "native_hook_worker_unavailable"),
        ("admission_expired", "native_hook_worker_unavailable"),
    ],
)
def test_cli_without_a_worker_withholds_posttool_destination(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    harness: str,
    failure: str,
    reason_code: str,
) -> None:
    def broken_worker(**_kwargs: object) -> None:
        raise RuntimeError("injected worker construction failure")

    monkeypatch.setattr(authority, "ResidentEvidenceClient", lambda **_kwargs: None)
    monkeypatch.setattr(authority, "HookWorker", broken_worker)
    if failure != "worker_construction":
        event = "PostToolUse" if failure == "admission_expired" else None
        monkeypatch.setattr(
            authority,
            "native_cli_hook_admission",
            lambda _payload, *, started_at, **_kwargs: CliAdmission(event, started_at, None),
        )
    context = HarnessContext(
        home_dir=tmp_path / "home",
        workspace_dir=tmp_path / "workspace",
        guard_home=tmp_path / "guard-home",
    )
    store = GuardStore(context.guard_home)
    if failure != "worker_construction":
        # Exercise unavailable admission with an already running renderer.
        _ = authority.native_cli_hook_emit(harness, {}, event_name="PostToolUse", guard_home=context.guard_home)
    output = io.StringIO()
    rc = authority.route_native_hook(
        _Args(harness=harness),
        context=context,
        payload={"hook_event_name": "PostToolUse"},
        runtime_workspace=context.workspace_dir,
        store=store,
        output_stream=output,
    )
    response = json.loads(output.getvalue())

    assert rc == 0
    assert response["reason_code"] == reason_code
    assert response["structured_content_mediation"] == {
        "schema": "guard-structured-content-mediation.v1",
        "action": "withhold",
        "reason_code": "structured_native_edge_unavailable",
    }


@pytest.mark.parametrize("harness", ["pi", "omp"])
def test_cli_native_unavailable_keeps_optional_structured_destination_off(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    harness: str,
) -> None:
    response, rc = _emit_unavailable(
        monkeypatch,
        tmp_path,
        harness=harness,
        event_name="PostToolUse",
        destination_required=False,
    )

    assert rc == 0
    assert response["decision"] == "allow"
    assert response["policy_action"] == "allow"
    assert response["reason_code"] == "native_hook_worker_exception"
    assert "structured_content_mediation" not in response


def test_cli_native_unavailable_blocks_the_prompt(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    response, rc = _emit_unavailable(
        monkeypatch,
        tmp_path,
        harness="pi",
        event_name="UserPromptSubmit",
        destination_required=False,
    )

    # pi/omp are envelope-driven: a preemptive (UserPromptSubmit) block rides
    # the decision envelope and exits 0 — nonzero rc reads as a hook error.
    # Gauntlet-verified: omp deny arrives as decision==deny while host exits 0.
    assert rc == 0
    assert response["decision"] == "block"
    assert response["reason_code"] == "native_prompt_unavailable"
