from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep
from codex_plugin_scanner.guard.harness_context import HarnessContext


@pytest.mark.parametrize("names", [[], ["codex"], ["cursor", "codex"], ["codex", "codex"], ["codex", "other"]])
def test_receipt_retirement_requires_the_full_ordered_scope(names: list[str]) -> None:
    plans = [{"harness": name, "reasons": [], "hook_count": 0} for name in ("codex", "cursor")]
    report = {"status": "removed", "harnesses": [{"harness": name} for name in names]}
    with pytest.raises(hook_removal_sweep.SweepUnavailableError, match="scope mismatch"):
        hook_removal_sweep.check_report(report, [str(row["harness"]) for row in plans], False)


def test_removal_encoding_checks_the_actual_local_launch_size() -> None:
    from codex_plugin_scanner.guard.native_stdio import FrameTooLargeError, encode_frame

    limit = hook_removal_sweep._WIRE["driver"]["reply_limit"]
    base = encode_frame({"resident_receipts": True, "fixture": ""}, limit)
    text = "a" * (limit - len(base))
    assert len(encode_frame({"resident_receipts": True, "fixture": text}, limit)) == limit
    with pytest.raises(FrameTooLargeError):
        encode_frame({"resident_receipts": False, "fixture": text}, limit)


@pytest.mark.parametrize("resident_receipts", [True, False])
def test_removal_launch_requires_runtime_that_renders_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resident_receipts: bool
) -> None:
    import json

    from codex_plugin_scanner.guard.store import GuardStore
    from tests.test_guard_hook_removal import _claude_settings, _context

    context = _context(tmp_path)
    settings = context.home_dir / ".claude/settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps(_claude_settings()))
    store = GuardStore(context.guard_home)
    offers = iter([resident_receipts])
    monkeypatch.setattr(hook_removal, "_resident_supports_removal_receipts", lambda: next(offers))
    report = hook_removal.remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == "removed" and report["removed_hook_count"] == 2
    assert {entry.suffix for entry in (context.guard_home / "hook-removal-receipts").iterdir()} == {
        ".attempt",
        ".retired",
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
    plans = [
        {"harness": harness, "reasons": ["managed_install"], "hook_count": 1} for harness in ("claude-code", "codex")
    ]
    observed: list[str] = []
    directory = tmp_path / "receipt-backups"

    def run(_path, _deadline, driver, request, respond):
        assert driver["command"] == ["hook-removal-driver", "--stdio"]
        observed.append("run")
        if outcome == "refused":
            raise RuntimeError("untrusted native detail")
        ticket = {
            "home": str(tmp_path),
            "guard_home": str(tmp_path),
            "workspace": None,
            "receipt_id": "a" * 32,
            "workflow": {**request["start"], "stamp": "20261217T000000Z", "targets": plans},
        }
        facts = respond({"targets": ["claude-code", "codex"], "recovery": ticket})
        assert facts is not None and facts["resident_receipts"] is True
        if outcome == "uncertain_ack":
            report = {"status": "partial", "outcome_unconfirmed": True, "harnesses": []}
            assert respond({"delivery": report}) is None
            return report
        if outcome == "unrendered":
            report = {
                "status": "removed",
                "harnesses": [{"harness": "codex", "adapter_failure": {"kind": "runtime", "message": "fixture"}}],
            }
            return respond({"delivery": report})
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

    monkeypatch.setattr(hook_removal, "_resident_supports_removal_receipts", lambda: True)
    monkeypatch.setattr(hook_removal, "list_harnesses", lambda: ("claude-code", "codex"))
    monkeypatch.setattr(hook_removal, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal, "wire_context", lambda *_a: {})
    monkeypatch.setattr("codex_plugin_scanner.guard.native_context._resolve_digest_home", lambda *_a: tmp_path)
    monkeypatch.setattr("codex_plugin_scanner.guard.native_stdio.exchange", run)
    monkeypatch.setattr(hook_removal, "recover_removal_controller", recover)
    store = SimpleNamespace(guard_source="default", list_managed_installs=lambda: [])
    report = hook_removal.remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == "partial"
    if outcome == "uncertain_ack":
        assert report["outcome_unconfirmed"] is True
        assert observed == ["run"]
        return
    if outcome == "refused":
        assert report["removed_hook_count"] == 0 and report["backups"] == []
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
