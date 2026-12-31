"""Native preflight gates the existing adapter handoff on a fresh scan."""

from __future__ import annotations

import argparse
import json
from io import StringIO
from typing import TYPE_CHECKING, cast
from unittest.mock import Mock

import pytest

from codex_plugin_scanner.guard import hook_removal
from codex_plugin_scanner.guard.cli import commands_remove_hooks
from codex_plugin_scanner.guard.hook_removal_sweep import SweepUnavailableError
from tests.test_guard_hook_removal import _context

if TYPE_CHECKING:
    from pathlib import Path

    from codex_plugin_scanner.guard.harness_context import HarnessContext
    from codex_plugin_scanner.guard.store import GuardStore


ROW = {"harness": "codex", "reasons": ["managed_install"], "files_with_hooks": [], "hook_count": 0}


@pytest.fixture(autouse=True)
def _preflight_capability(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hook_removal, "list_harnesses", lambda: ("codex", "cursor"))

    def no_legacy_plan(*_args: object) -> None:
        pytest.fail("the native preflight must own the fresh scan")

    monkeypatch.setattr(hook_removal, "removal_scan", no_legacy_plan)


def _store() -> GuardStore:
    return cast(
        "GuardStore", Mock(guard_source="default", list_managed_installs=lambda: [{"harness": "codex", "active": True}])
    )


def test_plan_only_runtime_can_preview_but_cannot_remove(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("codex_plugin_scanner.guard.native_stdio.driver_path", lambda *_: None)
    monkeypatch.setattr(hook_removal, "removal_plans", lambda *_args: [ROW])
    context = _context(tmp_path)
    preview = hook_removal.remove_all_guard_hooks(context=context, store=_store(), dry_run=True)
    assert preview["harnesses"] == [ROW]
    actual = hook_removal.remove_all_guard_hooks(context=context, store=_store())
    assert actual["status"] == "partial" and actual["removed_hook_count"] == 0


@pytest.mark.parametrize("supports_preflight", [True, False])
def test_missing_preflight_never_certifies_an_empty_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, supports_preflight: bool
) -> None:
    def unavailable(*_args, **_kwargs):
        raise SweepUnavailableError("lost reply")

    def legacy_scan(*_args):
        assert not supports_preflight
        return []

    if supports_preflight:
        monkeypatch.setattr("codex_plugin_scanner.guard.native_stdio.exchange", unavailable)
    else:
        monkeypatch.setattr("codex_plugin_scanner.guard.native_stdio.driver_path", lambda *_: None)
    monkeypatch.setattr(hook_removal, "removal_plans", legacy_scan)
    preview = hook_removal.remove_all_guard_hooks(context=_context(tmp_path), store=_store(), dry_run=True)
    assert preview["status"] == "planned"
    rows = preview["harnesses"]
    assert isinstance(rows, list)
    assert [row["harness"] for row in rows] == ["codex", "cursor"]
    assert all("hook_scan_unavailable" in row["reasons"] for row in rows)


@pytest.mark.parametrize("status", ["partial", "removed", "nothing_to_remove"])
def test_stop_daemon_requires_completed_removal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str) -> None:
    from codex_plugin_scanner.guard import daemon_stop

    context = _context(tmp_path)
    stopped: list[Path] = []
    monkeypatch.setattr(commands_remove_hooks, "removal_gate_enabled", lambda _home: True)
    monkeypatch.setattr(commands_remove_hooks, "validate_grant", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(commands_remove_hooks, "lifecycle_authority_home", lambda home, **_kwargs: home)
    monkeypatch.setattr(commands_remove_hooks, "remove_all_guard_hooks", lambda **_kwargs: {"status": status})
    monkeypatch.setattr(daemon_stop, "stop_guard_daemon", lambda home: stopped.append(home))
    result = commands_remove_hooks.run_hook_removal(
        argparse.Namespace(json=True, stop_daemon=True),
        guard_home=context.guard_home,
        context=context,
        store=_store(),
        output_stream=StringIO(),
    )
    assert result == int(status == "partial")
    assert stopped == ([] if status == "partial" else [context.guard_home])


@pytest.mark.parametrize(("dry_run", "status"), [(False, "partial"), (True, "planned"), (False, "planned")])
def test_conflicting_shutdown_reply_cannot_stop_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dry_run: bool, status: str
) -> None:
    from codex_plugin_scanner.guard import daemon_stop

    context = _context(tmp_path)
    output = StringIO()
    remove = Mock(return_value={"status": status})
    stop = Mock()
    monkeypatch.setattr(commands_remove_hooks, "removal_gate_enabled", lambda _home: True)
    monkeypatch.setattr(commands_remove_hooks, "validate_grant", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(commands_remove_hooks, "lifecycle_authority_home", lambda home, **_kwargs: home)
    monkeypatch.setattr(commands_remove_hooks, "remove_all_guard_hooks", remove)
    monkeypatch.setattr(
        commands_remove_hooks, "removal_control", Mock(return_value={"success": True, "stop_daemon": True})
    )
    monkeypatch.setattr(daemon_stop, "stop_guard_daemon", stop)
    code = commands_remove_hooks.run_hook_removal(
        argparse.Namespace(json=True, stop_daemon=True, dry_run=dry_run),
        guard_home=context.guard_home,
        context=context,
        store=_store(),
        output_stream=output,
    )
    assert code == 1 and json.loads(output.getvalue()) == {"status": status}
    remove.assert_called_once()
    stop.assert_not_called()


def test_lost_disposition_preserves_report_without_retry_or_shutdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import daemon_stop

    context = _context(tmp_path)
    report = {"status": "removed", "backup_dir": "copies"}
    remove = Mock(return_value=report)
    decide = Mock(side_effect=SweepUnavailableError("lost reply"))
    monkeypatch.setattr(commands_remove_hooks, "removal_gate_enabled", lambda _home: True)
    monkeypatch.setattr(commands_remove_hooks, "validate_grant", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(commands_remove_hooks, "lifecycle_authority_home", lambda home, **_kwargs: home)
    monkeypatch.setattr(commands_remove_hooks, "remove_all_guard_hooks", remove)
    monkeypatch.setattr(commands_remove_hooks, "removal_control", decide)
    monkeypatch.setattr(daemon_stop, "stop_guard_daemon", lambda _home: pytest.fail("unexpected shutdown"))
    output = StringIO()
    code = commands_remove_hooks.run_hook_removal(
        argparse.Namespace(json=True, stop_daemon=True),
        guard_home=context.guard_home,
        context=context,
        store=_store(),
        output_stream=output,
    )
    assert code == 1 and json.loads(output.getvalue()) == report
    remove.assert_called_once()
    decide.assert_called_once_with(surface="cli", dry_run=False, status="removed", stop_daemon=True)


def test_removal_takes_the_native_plan_after_confirmation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    context = _context(tmp_path)
    steps: list[str] = []
    monkeypatch.setattr(commands_remove_hooks, "removal_gate_enabled", lambda _home: False)
    monkeypatch.setattr(commands_remove_hooks, "lifecycle_authority_home", lambda home, **_kwargs: home)
    monkeypatch.setattr(commands_remove_hooks, "confirm_hook_removal", lambda *_args: steps.append("confirmed"))

    def managed_installs() -> list[dict[str, object]]:
        assert steps == ["confirmed"]
        return [{"harness": "codex", "active": True}]

    from codex_plugin_scanner.guard import native_stdio
    from codex_plugin_scanner.guard.native_context import bound_context_digest_home

    decode = native_stdio.decode_frame

    def observe(line: bytes, limit: int):
        frame = decode(line, limit)
        if "targets" in frame:
            assert steps == ["confirmed"]
            assert frame["targets"] == ["codex"]
            ledger = frame["recovery"]["workflow"]
            assert ledger["source"] == "default"
            assert ledger["targets"] == [{"harness": "codex", "reasons": ["managed_install"], "hook_count": 0}]
            steps.append("scanned")
        return frame

    original_facts = hook_removal._native_target_facts

    def adapter(ctx: HarnessContext, name: str):
        assert steps == ["confirmed", "scanned"]
        assert ctx == context and name == "codex"
        steps.append("adapter")
        return original_facts(ctx, name)

    context.guard_home.mkdir(exist_ok=True)
    monkeypatch.setattr(native_stdio, "decode_frame", observe)
    monkeypatch.setattr(hook_removal, "_native_target_facts", adapter)
    output = StringIO()
    with bound_context_digest_home(context.guard_home):
        assert (
            commands_remove_hooks.run_hook_removal(
                argparse.Namespace(json=True),
                guard_home=context.guard_home,
                context=context,
                store=cast("GuardStore", Mock(guard_source="default", list_managed_installs=managed_installs)),
                output_stream=output,
            )
            == 0
        ), output.getvalue()
    assert steps == ["confirmed", "scanned", "adapter"]
    assert json.loads(output.getvalue())["status"] == "removed"


@pytest.mark.parametrize(
    "fault", ["repeated", "unknown", "resumed", "wrong_source", "wrong_time", "missing_id", "overflow", "boolean"]
)
def test_invalid_native_start_never_dispatches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    def preflight(*_args: object, start: dict[str, str], **_kwargs: object) -> dict[str, object]:
        row = {"harness": "codex", "reasons": ["managed_install"], "hook_count": 0}
        if fault in {"overflow", "boolean"}:
            row["hook_count"] = 2**64 if fault == "overflow" else True
        if fault == "unknown":
            row["reasons"] = ["hook_scan_unavailable"]
        workflow: dict[str, object] = {
            **start,
            "stamp": "20261217T000000Z",
            "targets": [row, row] if fault == "repeated" else [row],
        }
        if fault == "resumed":
            workflow["results"] = []
        if fault == "wrong_source":
            workflow["source"] = "other"
        if fault == "wrong_time":
            workflow["now"] = "1970-01-01T00:00:00Z"
        return {"workflow": workflow, "receipt_id": "" if fault == "missing_id" else "a" * 32}

    from codex_plugin_scanner.guard import native_stdio

    decode = native_stdio.decode_frame

    def corrupt(line: bytes, limit: int):
        frame = decode(line, limit)
        if "recovery" in frame:
            ledger = frame["recovery"]
            ledger.update(preflight(start={key: ledger["workflow"][key] for key in ("now", "source")}))
        return frame

    monkeypatch.setattr(native_stdio, "decode_frame", corrupt)
    monkeypatch.setattr(hook_removal, "_native_target_facts", Mock(side_effect=AssertionError))
    report = hook_removal.remove_all_guard_hooks(context=_context(tmp_path), store=_store())
    assert report["status"] == "partial" and report["removed_hook_count"] == 0


@pytest.mark.parametrize(
    ("dry_run", "reply", "status"),
    [
        (True, {"report": {"dry_run": True, "status": "planned", "harnesses": [ROW]}}, "planned"),
        (False, {"plans": [ROW, ROW]}, "partial"),
        (False, {"plans": [{**ROW, "reasons": ["hook_scan_unavailable"]}]}, "partial"),
        (False, None, "partial"),
    ],
)
def test_terminal_or_unavailable_preflight_never_calls_an_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dry_run: bool, reply: dict[str, object] | None, status: str
) -> None:
    def preflight(*_args: object, **_kwargs: object) -> object:
        if reply is None:
            raise SweepUnavailableError("native hook sweep unavailable")
        return reply.get("report")

    def no_adapter(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("the preflight did not authorize adapter work")

    monkeypatch.setattr("codex_plugin_scanner.guard.native_stdio.exchange", preflight)
    monkeypatch.setattr(hook_removal, "_native_target_facts", no_adapter)
    report = hook_removal.remove_all_guard_hooks(context=_context(tmp_path), store=_store(), dry_run=dry_run)
    assert report["status"] == status
    if status == "partial":
        assert report["backup_dir"] is None and report["removed_hook_count"] == 0
    else:
        assert reply is not None and report == reply["report"]


@pytest.mark.parametrize(
    "reply",
    [
        {"plans": []},
        {"plans": [], "clean": True},
        {"remaining_harnesses": [ROW], "clean": True},
        {"remaining_harnesses": [], "clean": False},
        {"remaining_harnesses": [], "clean": 1},
        {"remaining_harnesses": [{**ROW, "harness": "unknown"}], "clean": False},
    ],
)
def test_post_state_never_accepts_an_unverified_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: dict[str, object]
) -> None:
    from codex_plugin_scanner.guard import hook_removal_sweep

    monkeypatch.setattr(hook_removal, "removal_scan", hook_removal_sweep.removal_scan)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", lambda *_args, **_kwargs: reply)
    context = _context(tmp_path)
    result = hook_removal.removal_post_state(context, _store())
    assert result["clean"] is False
    rows = result["remaining_harnesses"]
    assert isinstance(rows, list)
    assert [row["harness"] for row in rows] == ["codex", "cursor"]
    assert all("hook_scan_unavailable" in row["reasons"] for row in rows)


def test_confirmation_sends_scan_inputs_to_the_native_prompt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import hook_removal_sweep

    scan = Mock(return_value={"remaining_harnesses": [ROW], "clean": False})
    monkeypatch.setattr(hook_removal, "removal_scan", hook_removal_sweep.removal_scan)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", scan)
    plans: list[dict[str, object]] = []
    monkeypatch.setattr(hook_removal, "_confirm_plan", plans.append)
    context = _context(tmp_path)
    hook_removal.confirm_hook_removal(context, _store())
    scan.assert_not_called()
    assert plans == [
        {
            "home": str(context.home_dir),
            "workspace": str(context.workspace_dir) if context.workspace_dir is not None else None,
            "harnesses": list(hook_removal.list_harnesses()),
            "active": ["codex"],
        }
    ]
    assert hook_removal.removal_post_state(context, _store()) == {"remaining_harnesses": [ROW], "clean": False}
    scan.assert_called_once()
    assert scan.call_args.args[0] == "native-hook-removal-post-state-v1"
    assert scan.call_args.args[2] == {"schema": "hook-removal-sweep.v1", "op": "post-state", "plan": plans[0]}
    assert scan.call_args.kwargs["allow_bundled_helper"] is True
