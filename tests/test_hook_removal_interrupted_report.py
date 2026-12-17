from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep, hook_removal_workflow
from codex_plugin_scanner.guard.harness_context import HarnessContext
from tests.test_guard_hook_removal import _context
from tests.test_guard_native_hook_removal import _store


def test_lost_controller_reply_reads_receipts_without_replaying_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex")]
    observed: list[str] = []
    recovered = {
        "status": "partial",
        "harnesses": [{"harness": "claude-code", "adapter_uninstall": "ok"}],
    }

    def run(request: str, *, target_count: int) -> dict[str, object]:
        assert '"op": "run-workflow"' in request
        assert target_count == 2
        observed.append("run")
        raise TimeoutError("controller reply lost")

    def recover(controller: dict[str, object]) -> dict[str, object]:
        assert "transport" not in controller
        observed.append("recover")
        return {"report": recovered}

    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "supports_removal_controller", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal_workflow, "run_removal_controller", run)
    monkeypatch.setattr(hook_removal_workflow, "recover_removal_controller", recover)
    monkeypatch.setattr(hook_removal_workflow, "ask", lambda *_a, **_k: pytest.fail("write replayed"))
    monkeypatch.setattr(hook_removal_workflow, "retire_removal_workflow", lambda *_a: pytest.fail("receipts retired"))

    assert (
        hook_removal_workflow.run_native_workflow(
            context, _store("default"), plans, stamp="20261217T000000Z", now="2026-12-17T00:00:00+00:00"
        )
        == recovered
    )
    assert observed == ["run", "recover"]


def test_unanswered_interrupted_report_preserves_acknowledged_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex", "cursor")]
    stamp = "20261217T000000Z"
    backup = context.guard_home / "backups" / f"hook-removal-{stamp}" / "claude-settings"
    backup.parent.mkdir(parents=True)
    backup.write_bytes(b"original settings")
    displayed_copy = {"harness": "claude-code", "original_path": str(tmp_path / "settings"), "backup_path": str(backup)}
    acknowledged = {
        "results": [{"harness": "claude-code", "adapter_uninstall": "ok"}],
        "entries": [{**displayed_copy, "sha256": "a" * 64}],
    }
    targets: list[str] = []
    reports: list[str] = []

    def step(op: str, _context: HarnessContext, *, harness: str, **_: object) -> dict[str, object]:
        assert op == "hook_removal_workflow"
        targets.append(harness)
        if harness == "claude-code":
            return {"workflow": acknowledged, "next_harness": "codex"}
        assert harness == "codex"
        raise TimeoutError("target reply lost")

    def answer(feature: str, command: str, request: dict[str, object], **_: object) -> None:
        assert command == "hook-removal-sweep" and request["op"] == "finish-report"
        reports.append(feature)
        report = request["finish_report"]
        assert isinstance(report, dict)
        if feature == "native-hook-removal-interrupted-report-v1":
            assert report["interrupted_workflow"]["receipt_workflow"] is acknowledged
            assert report["transport_error"] == "TimeoutError: target reply lost"
        else:
            assert feature == "native-hook-removal-abandoned-report-v1"
            assert report["abandoned_workflow"] is acknowledged
            assert report["unanswered"] == {"harness": "codex", "error": "TimeoutError: target reply lost"}

    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "supports_removal_controller", lambda: False)
    monkeypatch.setattr(hook_removal_workflow, "supports_interrupted_report", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "_native_target_facts", lambda *_: {})
    monkeypatch.setattr(hook_removal_workflow, "ask", step)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", answer)
    monkeypatch.setattr(
        hook_removal_workflow, "finish_removal_workflow", lambda *_a, **_k: pytest.fail("repeated finalization")
    )

    report = hook_removal_workflow.run_native_workflow(
        context, _store("default"), plans, stamp=stamp, now="2026-12-17T00:00:00Z"
    )

    assert targets == ["claude-code", "codex"]
    assert reports == ["native-hook-removal-interrupted-report-v1", "native-hook-removal-abandoned-report-v1"]
    assert report["status"] == "partial"
    rows = report["harnesses"]
    assert isinstance(rows, list)
    assert [row["adapter_uninstall"] for row in rows] == ["ok", "error", "skipped"]
    assert report["backups"] == [displayed_copy]
    assert backup.read_bytes() == b"original settings"
