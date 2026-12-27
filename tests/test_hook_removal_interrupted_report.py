from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep
from codex_plugin_scanner.guard.harness_context import HarnessContext


@pytest.mark.parametrize("names", [[], ["codex"], ["cursor", "codex"], ["codex", "codex"], ["codex", "other"]])
def test_receipt_retirement_requires_the_full_ordered_scope(names: list[str]) -> None:
    plans = [hook_removal.HarnessPlan(name) for name in ("codex", "cursor")]
    report = {"status": "removed", "harnesses": [{"harness": name} for name in names]}
    with pytest.raises(hook_removal_sweep.SweepUnavailableError, match="scope mismatch"):
        hook_removal._validated_report({"report": report}, plans)


def test_removal_encoding_checks_the_actual_local_launch_size() -> None:
    limit = hook_removal_sweep._WIRE["input_limit"]
    local, resident = hook_removal_sweep._WIRE["launch"]
    base = hook_removal_sweep.encode_removal_controller(resident, {}, {"fixture": ""})
    assert base is not None
    transport = {"fixture": "a" * (limit - len(base.wire))}
    assert hook_removal_sweep.encode_removal_controller(resident, {}, transport) is not None
    assert hook_removal_sweep.encode_removal_controller(local, {}, transport) is None


@pytest.mark.parametrize("resident_receipts", [True, False])
def test_removal_launch_requires_runtime_that_renders_reports(
    monkeypatch: pytest.MonkeyPatch, resident_receipts: bool
) -> None:
    import json

    def on_dispatch() -> None:
        pass

    def answer(feature: str, command: str, payload: str, **options: object) -> dict[str, object]:
        assert feature == (
            "native-hook-removal-recovery-report-v1" if resident_receipts else "native-hook-removal-local-targets-v1"
        )
        assert command == "hook-removal-sweep"
        assert json.loads(payload)["op"] == ("run-workflow" if resident_receipts else "run-workflow-local")
        assert options["allow_bundled_helper"] is True
        assert options["extra_features"] == ("native-hook-removal-receipt-ack-v1",)
        assert options["on_dispatch"] is on_dispatch
        return {"report": {"status": "removed"}}

    monkeypatch.setattr(hook_removal_sweep, "_resident_supports_removal_receipts", lambda: resident_receipts)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", answer)
    monkeypatch.setattr(hook_removal_sweep, "runtime_offers", lambda *a, **kw: True)
    route = hook_removal_sweep.removal_route()
    assert route is not None
    request = hook_removal_sweep.encode_removal_controller(route, {}, {})
    assert request is not None
    monkeypatch.setattr(hook_removal_sweep, "_resident_supports_removal_receipts", lambda: pytest.fail("renegotiated"))
    assert hook_removal_sweep.run_removal_controller(request, target_count=1, on_dispatch=on_dispatch) == {
        "report": {"status": "removed"}
    }


def test_removal_recovery_can_use_bundled_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    controller = {"receipt_id": "a" * 32}

    def answer(feature: str, command: str, request: dict[str, object], **options: object) -> dict[str, object]:
        assert feature == "native-hook-removal-recovery-report-v1"
        assert command == "hook-removal-sweep"
        assert request == {"schema": "hook-removal-sweep.v1", "op": "recover-workflow", "controller": controller}
        assert options["allow_bundled_helper"] is True
        return {"report": {"status": "partial"}}

    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", answer)
    assert hook_removal_sweep.recover_removal_controller(controller) == {"report": {"status": "partial"}}


@pytest.mark.parametrize("outcome", ["refused", "native", "recovered", "raw", "unrendered", "lost", "uncertain_ack"])
def test_lost_controller_reply_reads_receipts_without_replaying_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    context = HarnessContext(home_dir=tmp_path, workspace_dir=None, guard_home=tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex")]
    observed: list[str] = []
    directory = tmp_path / "receipt-backups"

    def run(
        request: hook_removal_sweep.ControllerRequest, *, target_count: int, on_dispatch: Callable[[], None]
    ) -> dict[str, object]:
        assert '"op":"run-workflow"' in request.wire
        assert target_count == 2
        observed.append("run")
        if outcome == "refused":
            raise RuntimeError("untrusted native detail")
        on_dispatch()
        if outcome == "uncertain_ack":
            return {
                "report": {"status": "partial", "outcome_unconfirmed": True, "harnesses": []},
                "acknowledgement": "a" * 64,
            }
        if outcome == "unrendered":
            return {
                "report": {
                    "status": "removed",
                    "harnesses": [{"harness": "codex", "adapter_failure": {"kind": "runtime", "message": "fixture"}}],
                },
                "acknowledgement": "a" * 64,
            }
        raise TimeoutError("controller reply lost")

    def recover(controller: dict[str, object]) -> dict[str, object]:
        assert "transport" not in controller
        observed.append("recover")
        if outcome == "lost":
            raise TimeoutError("receipt recovery reply lost")
        if outcome in {"native", "recovered"}:
            confirmed = outcome == "recovered"
            return {
                "report": {
                    "status": "partial",
                    "harnesses": [{"harness": "claude-code", "adapter_uninstall": "ok"}],
                    "outcome_unconfirmed": True,
                    "backup_dir": str(directory) if confirmed else None,
                    "possible_backup_dir": None if confirmed else str(directory),
                    "backups": [{"backup_path": str(directory / "copy")}] if confirmed else [],
                    "remaining": None,
                    "removed_hook_count": None,
                    "affected_harness_count": None,
                }
            }
        return {
            "report": {
                "status": "partial",
                "harnesses": [{"harness": "claude-code", "adapter_uninstall": "ok"}],
                "backup_dir": str(directory),
                "backups": [{"backup_path": str(directory / "copy")}],
            }
        }

    monkeypatch.setattr(hook_removal, "removal_route", lambda: hook_removal._WIRE["launch"][1])
    monkeypatch.setattr(hook_removal, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal, "wire_context", lambda *_a: {})
    monkeypatch.setattr("codex_plugin_scanner.guard.native_context._resolve_digest_home", lambda *_a: tmp_path)
    monkeypatch.setattr(hook_removal, "run_removal_controller", run)
    monkeypatch.setattr(hook_removal, "recover_removal_controller", recover)
    monkeypatch.setattr(hook_removal, "retire_removal_workflow", lambda *_a: pytest.fail("receipts retired"))

    report = hook_removal._dispatch(
        context,
        plans,
        {
            "receipt_id": "a" * 32,
            "workflow": {
                "targets": [{"harness": plan.harness, "reasons": [], "hook_count": 1} for plan in plans],
                "source": "default",
                "stamp": "20261217T000000Z",
                "now": "2026-12-17T00:00:00+00:00",
            },
        },
    )
    assert report["status"] == "partial"
    if outcome == "uncertain_ack":
        assert report["outcome_unconfirmed"] is True
        assert observed == ["run"]
        return
    if outcome == "refused":
        assert report["reason"] == "native_hook_removal_not_dispatched"
        assert "outcome_unconfirmed" not in report
        assert "possible_backup_dir" not in report
        assert "untrusted native detail" not in repr(report)
        assert observed == ["run"]
        return

    assert report["outcome_unconfirmed"] is True
    assert report["backup_dir"] == (str(directory) if outcome == "recovered" else None)
    assert report["possible_backup_dir"] == (str(directory) if outcome == "native" else None)
    for field in ("remaining", "removed_hook_count", "affected_harness_count"):
        assert report[field] is None
    if outcome in {"native", "recovered"}:
        assert report["harnesses"] == [{"harness": "claude-code", "adapter_uninstall": "ok"}]
    else:
        rows = report["harnesses"]
        assert isinstance(rows, list)
        assert [row["harness"] for row in rows] == ["claude-code", "codex"]
        assert report["backups"] == []
    assert observed == ["run", "recover"]
