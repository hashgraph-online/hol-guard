from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard import hook_removal, hook_removal_workflow
from tests.hook_removal_native_support import _store
from tests.test_guard_hook_removal import _context


@pytest.mark.parametrize("recover_receipts", [True, False])
def test_lost_controller_reply_reads_receipts_without_replaying_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recover_receipts: bool
) -> None:
    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex")]
    observed: list[str] = []

    def run(request: str, *, target_count: int) -> dict[str, object]:
        assert '"op": "run-workflow"' in request
        assert target_count == 2
        observed.append("run")
        raise TimeoutError("controller reply lost")

    def recover(controller: dict[str, object]) -> dict[str, object]:
        assert "transport" not in controller
        observed.append("recover")
        if not recover_receipts:
            raise TimeoutError("receipt recovery reply lost")
        return {"report": {"status": "partial", "harnesses": [{"harness": "claude-code", "adapter_uninstall": "ok"}]}}

    monkeypatch.setattr(hook_removal_workflow, "supports_removal_controller", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal_workflow, "run_removal_controller", run)
    monkeypatch.setattr(hook_removal_workflow, "recover_removal_controller", recover)
    monkeypatch.setattr(hook_removal_workflow, "retire_removal_workflow", lambda *_a: pytest.fail("receipts retired"))

    report = hook_removal_workflow.run_native_workflow(
        context,
        _store("default"),
        plans,
        stamp="20261217T000000Z",
        now="2026-12-17T00:00:00+00:00",
    )
    assert report["status"] == "partial"
    if recover_receipts:
        assert report["harnesses"] == [{"harness": "claude-code", "adapter_uninstall": "ok"}]
    else:
        assert report["outcome_unconfirmed"] is True
        assert report["backup_dir"] == str(context.guard_home / "backups" / "hook-removal-20261217T000000Z")
        for row in report["harnesses"]:
            assert row["adapter_uninstall"] == "error"
            assert "backup copies may exist" in row["backup_error"]
        assert [row["harness"] for row in report["harnesses"]] == ["claude-code", "codex"]
    assert observed == ["run", "recover"]
