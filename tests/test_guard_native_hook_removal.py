from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner.guard import hook_removal_preflight
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.hook_removal import remove_all_guard_hooks
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_guard_hook_removal import GUARD_COMMAND, USER_COMMAND, _claude_settings, _context


@pytest.fixture(autouse=True)
def _legacy_preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hook_removal_preflight, "supports_removal_preflight", lambda: False)


@pytest.mark.parametrize("lost_on,finish_lost", [("claude-code", True), ("codex", True), ("codex", False)])
def test_removal_workflow_reports_a_lost_reply_without_repeating_the_target(
    tmp_path, monkeypatch, lost_on, finish_lost
):
    from codex_plugin_scanner.guard import hook_removal, hook_removal_workflow

    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex", "cursor")]
    calls: list[str] = []
    acknowledged = {"results": [{"harness": "claude-code", "adapter_uninstall": "ok"}], "entries": []}

    def step(op, _context, *, harness, workflow, **_kwargs):
        assert op == "hook_removal_workflow"
        calls.append(harness)
        if harness != lost_on:
            assert harness == "claude-code"
            return {"workflow": acknowledged, "next_harness": "codex"}
        if harness == "codex":
            assert workflow == acknowledged
        raise TimeoutError("native reply lost")

    def finish(_context, workflow, *, transport_error):
        if lost_on == "codex":
            assert workflow == acknowledged
        assert transport_error == "TimeoutError: native reply lost"
        if finish_lost:
            raise TimeoutError("native report lost")
        return {"status": "partial", "harnesses": acknowledged["results"]}

    monkeypatch.setattr(hook_removal, "plan_hook_removal", lambda *_args: plans)
    monkeypatch.setattr(hook_removal, "_native_target", lambda *_a, **_k: pytest.fail("mutation replayed"))
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal_workflow, "ask", step)
    monkeypatch.setattr(hook_removal_workflow, "finish_removal_workflow", finish)
    monkeypatch.setattr(hook_removal_workflow, "abandoned_removal_workflow", lambda *_a, **_k: None)

    store = cast("GuardStore", SimpleNamespace(guard_source="default"))
    report = remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == "partial"
    assert calls == (["claude-code"] if lost_on == "claude-code" else ["claude-code", "codex"])
    if finish_lost:
        expected = ["error", "skipped", "skipped"] if lost_on == "claude-code" else ["ok", "error", "skipped"]
        assert [row["adapter_uninstall"] for row in report["harnesses"]] == expected
        assert report["affected_harness_count"] == expected.count("ok")


@pytest.mark.parametrize("target_reply_lost", [False, True])
def test_native_abandoned_report_uses_only_the_acknowledged_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target_reply_lost: bool
) -> None:
    from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep, hook_removal_workflow

    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex", "cursor")]
    acknowledged = {"results": [], "entries": []}
    dispatches: list[str] = []
    finishes: list[str | None] = []
    recoveries: list[dict[str, object]] = []
    expected: dict[str, object] = {"status": "partial", "harnesses": [], "removed_hook_count": 0}

    def step(op: str, _context: HarnessContext, **fields: object) -> dict[str, object]:
        assert op == "hook_removal_workflow"
        harness = fields["harness"]
        assert isinstance(harness, str)
        dispatches.append(harness)
        if target_reply_lost and harness == "codex":
            raise TimeoutError("target reply lost")
        acknowledged["results"].append({"harness": harness, "adapter_uninstall": "ok"})
        following = plans[len(dispatches)].harness if len(dispatches) < len(plans) else None
        return {"workflow": acknowledged, "next_harness": following}

    def finish(_context: HarnessContext, workflow: dict[str, object], *, transport_error: str | None) -> dict:
        assert workflow is acknowledged
        finishes.append(transport_error)
        raise TimeoutError("finish reply lost")

    def recover(feature: str, command: str, request: dict[str, object], **kwargs: object) -> dict[str, object] | None:
        if feature == "native-hook-removal-progress-receipt-v1":
            return None
        assert feature == "native-hook-removal-abandoned-report-v1"
        assert command == "hook-removal-sweep"
        deadline = kwargs["deadline"]
        assert isinstance(deadline, float) and 0 < deadline - time.monotonic() <= 5
        assert request["schema"] == "hook-removal-sweep.v1" and request["op"] == "finish-report"
        recoveries.append(request)
        assert request["finish_report"] == {
            "guard_home": str(context.guard_home),
            "abandoned_workflow": acknowledged,
            "unanswered": {"harness": "codex", "error": "TimeoutError: target reply lost"}
            if target_reply_lost
            else None,
        }
        return expected

    monkeypatch.setattr(hook_removal, "plan_hook_removal", lambda *_args: plans)
    monkeypatch.setattr(hook_removal, "_native_target", lambda *_a, **_k: pytest.fail("mutation replayed"))
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal_workflow, "ask", step)
    monkeypatch.setattr(hook_removal_workflow, "finish_removal_workflow", finish)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", recover)
    monkeypatch.setattr(
        hook_removal_workflow, "retire_removal_workflow", lambda *_args: pytest.fail("retired a lost reply")
    )
    monkeypatch.setattr(hook_removal_workflow, "retained_backups", lambda *_args: pytest.fail("Python reconciled"))

    store = cast("GuardStore", SimpleNamespace(guard_source="default"))
    assert remove_all_guard_hooks(context=context, store=store) is expected
    assert len(recoveries) == 1
    if target_reply_lost:
        assert dispatches == ["claude-code", "codex"]
        assert finishes == ["TimeoutError: target reply lost"]
    else:
        assert dispatches == ["claude-code", "codex", "cursor"]
        assert finishes == [None, "TimeoutError: finish reply lost"]


def test_removal_recovers_a_committed_reply_without_resuming(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep, hook_removal_workflow

    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex", "cursor")]
    calls: list[tuple[str, str]] = []
    prefix: dict[str, object] = {"results": [{"harness": "claude-code", "adapter_uninstall": "ok"}], "entries": []}
    expected: dict[str, object] = {
        "status": "partial",
        "harnesses": [
            {"harness": "claude-code", "adapter_uninstall": "ok"},
            {"harness": "codex", "adapter_uninstall": "ok"},
            {"harness": "cursor", "adapter_uninstall": "skipped"},
        ],
    }

    def step(op: str, _context: HarnessContext, *, harness: str, workflow_receipt_id: str, **_) -> dict[str, object]:
        assert op == "hook_removal_workflow"
        calls.append((harness, workflow_receipt_id))
        if harness == "claude-code":
            return {"workflow": prefix, "next_harness": "codex"}
        assert harness == "codex"
        raise TimeoutError("reply lost after commit")

    def recover(feature: str, command: str, request: dict[str, object], **_) -> dict[str, object]:
        assert feature == "native-hook-removal-progress-receipt-v1"
        assert command == "hook-removal-sweep" and request["op"] == "finish-report"
        assert request["finish_report"] == {
            **hook_removal_sweep._roots(context),
            "guard_home": str(context.guard_home),
            "receipt_workflow": prefix,
            "receipt_id": calls[-1][1],
        }
        return expected

    monkeypatch.setattr(hook_removal, "plan_hook_removal", lambda *_args: plans)
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal_workflow, "ask", step)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", recover)
    monkeypatch.setattr(
        hook_removal_workflow, "finish_removal_workflow", lambda *_a, **_k: pytest.fail("finished after a lost reply")
    )
    store = cast("GuardStore", SimpleNamespace(guard_source="default"))
    assert remove_all_guard_hooks(context=context, store=store) is expected
    assert [harness for harness, _ in calls] == ["claude-code", "codex"]
    assert len({receipt for _, receipt in calls}) == 1


@pytest.mark.parametrize("report_mode", ["older-peer", "full-report", "malformed-report", "finish-report"])
def test_native_removal_keeps_progress_without_replaying_an_unanswered_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_mode: str
) -> None:
    from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep, hook_removal_workflow

    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex", "cursor")]
    copy = tmp_path / "settings.backup"
    copy.write_text("original")
    copied = {
        "harness": "claude-code",
        "original_path": str(tmp_path / "settings"),
        "backup_path": str(copy),
        "sha256": "a" * 64,
    }
    calls: list[tuple[str, list[str]]] = []
    legacy_reports = []

    def target(_context, _store, harness: str, *, skip: list[str], **_kwargs):
        calls.append((harness, skip))
        if harness == "codex":
            raise TimeoutError("native reply lost")
        assert harness == "claude-code"
        return {"adapter_uninstall": "ok", "swept_hook_count": 1, "sweep_errors": []}, [copied]

    def report(_context, outcomes: list[dict[str, object]]) -> dict[str, object]:
        legacy_reports.append(outcomes)
        assert [outcome["adapter_uninstall"] for outcome in outcomes] == ["ok", "error", "skipped"]
        return {"status": "partial", "removed_hook_count": 1, "affected_harness_count": 1, "remaining": []}

    def native_report(feature, command, request, **_kwargs):
        assert command == "hook-removal-sweep"
        if report_mode == "older-peer":
            return None
        if report_mode == "finish-report":
            assert feature == "native-hook-removal-finish-report-v1"
            assert request["op"] == "finish-report"
            finish = request["finish_report"]
            assert finish["entries"] == [copied]
            report_input = finish["report"]
            full = {**finish, "backups": [{key: value for key, value in copied.items() if key != "sha256"}]}
        else:
            assert feature == "native-hook-removal-full-report-v1"
            assert request["op"] == "report"
            report_input = request["report"]
            full = report_input["full"]
        assert [outcome["adapter_uninstall"] for outcome in report_input["outcomes"]] == ["ok", "error", "skipped"]
        assert full["retain_existing"] is True
        answer = {
            "dry_run": False,
            "status": "partial",
            "removed_hook_count": 1,
            "affected_harness_count": 1,
            "remaining": [],
            "harnesses": full["harnesses"],
            "backup_dir": full["backup_dir"],
            "backups": full["backups"],
            "reinstall_command": hook_removal.REINSTALL_COMMAND,
        }
        if report_mode == "malformed-report":
            answer["backups"] = [{}]
        return answer

    monkeypatch.setattr(hook_removal, "plan_hook_removal", lambda *_args: plans)
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: False)
    monkeypatch.setattr(hook_removal, "_supports_native_targets", lambda: True)
    monkeypatch.setattr(hook_removal, "_native_target", target)
    monkeypatch.setattr(hook_removal_sweep, "runtime_offers", lambda _feature: report_mode == "finish-report")
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", native_report)
    monkeypatch.setattr(hook_removal, "removal_report", report)
    monkeypatch.setattr(hook_removal, "_legacy_target", lambda *_a, **_k: pytest.fail("mutation replayed"))
    monkeypatch.setattr(hook_removal, "finalize_backups", lambda *_a, **_k: pytest.fail("backups pruned"))

    result = remove_all_guard_hooks(context=context, store=cast("GuardStore", object()))

    assert result["status"] == "partial"
    assert result["removed_hook_count"] == 1
    assert result["backups"] == [{key: value for key, value in copied.items() if key != "sha256"}]
    assert calls == [("claude-code", []), ("codex", [copied["original_path"]])]
    assert bool(legacy_reports) is (report_mode not in ("finish-report", "full-report"))


@pytest.mark.parametrize("reply_lost", [False, True])
def test_native_finish_removal_does_not_run_a_second_backup_finalizer(tmp_path, monkeypatch, reply_lost):
    from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep, hook_removal_workflow

    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan("claude-code", hook_count=1)]
    finalized = []
    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    directory = context.guard_home / "backups" / "hook-removal-20261211T000000Z"
    directory.mkdir(parents=True)
    unchanged = directory / "unchanged.json"
    surviving = directory / "changed.json"
    unchanged.write_bytes(b'{"unchanged":true}')
    surviving.write_bytes(b'{"original":true}')
    entries = [
        {
            "harness": "claude-code",
            "original_path": str(context.home_dir / copy.name),
            "backup_path": str(copy),
            "sha256": "a" * 64,
        }
        for copy in (unchanged, surviving)
    ]
    kept = {key: value for key, value in entries[1].items() if key != "sha256"}

    def finish(feature, command, request, **_kwargs):
        assert feature == "native-hook-removal-finish-report-v1"
        assert command == "hook-removal-sweep"
        args = request["finish_report"]
        assert args["retain_existing"] is False
        assert args["entries"] == entries
        finalized.append(args)
        unchanged.unlink()
        if reply_lost:
            return None
        return {
            "dry_run": False,
            "status": "removed",
            "removed_hook_count": 1,
            "affected_harness_count": 1,
            "remaining": [],
            "harnesses": args["harnesses"],
            "backup_dir": str(directory),
            "backups": [kept],
            "reinstall_command": hook_removal.REINSTALL_COMMAND,
        }

    monkeypatch.setattr(hook_removal, "plan_hook_removal", lambda *_args: plans)
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: False)
    monkeypatch.setattr(hook_removal, "_supports_native_targets", lambda: True)
    monkeypatch.setattr(hook_removal, "_native_target", lambda *_a, **_k: ({"adapter_uninstall": "ok"}, entries))
    monkeypatch.setattr(hook_removal_sweep, "runtime_offers", lambda _feature: True)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", finish)
    monkeypatch.setattr(hook_removal, "full_removal_report", lambda *_a, **_k: {})
    monkeypatch.setattr(hook_removal, "finalize_backups", lambda *_a, **_k: pytest.fail("backup finalization replayed"))
    monkeypatch.setattr(
        hook_removal,
        "removal_report",
        lambda *_args: {"status": "removed", "removed_hook_count": 1, "affected_harness_count": 1, "remaining": []},
    )

    report = remove_all_guard_hooks(context=context, store=cast("GuardStore", object()), now=now)
    assert len(finalized) == 1
    assert report["status"] == ("partial" if reply_lost else "removed")
    assert report["harnesses"] == finalized[0]["harnesses"]
    assert report["backups"] == [kept]
    assert not unchanged.exists()
    assert surviving.read_bytes() == b'{"original":true}'


def test_native_target_preserves_managed_uninstall_fields_and_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import hook_removal, native_harness_client, native_install_facts, native_owned

    context = _context(tmp_path)
    store = cast("GuardStore", SimpleNamespace(guard_source="caller"))
    monkeypatch.setattr(native_owned, "owner_request", lambda *_a, **_k: {"client_pid": 17})
    monkeypatch.setattr(
        native_install_facts,
        "install_facts",
        lambda *_a, **_k: {"source": "default", "now": "delegated", "delegates": {"codex": True}},
    )

    def ask(op: str, received: HarnessContext, **fields: object) -> dict[str, object]:
        assert (op, received, fields["harness"]) == ("hook_removal_target", context, "paseo")
        assert fields["client_pid"] == 17
        assert fields["delegates"] == {"codex": True}
        assert fields["source"] == "caller"
        assert fields["now"] == "2026-11-18T00:00:00+00:00"
        return {
            "result": {
                "adapter_uninstall": "error",
                "adapter_failure": {"kind": "transition", "reason": "pending_transition"},
            },
            "backups": [],
        }

    monkeypatch.setattr(native_harness_client, "ask", ask)
    result, backups = hook_removal._native_target(
        context, store, "paseo", stamp="20261118T000000Z", now="2026-11-18T00:00:00+00:00", skip=[]
    )
    assert result == {
        "adapter_uninstall": "error",
        "adapter_error": "TransitionError: Runtime transition requires recovery: pending_transition",
    }
    assert backups == []


def test_packaged_native_removal_updates_the_store_and_preserves_the_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import hook_removal, hook_removal_workflow
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not hook_removal._supports_native_targets():
        pytest.skip("runtime does not support the native removal target")
    if hook_removal_workflow.supports_native_workflow():
        monkeypatch.setattr(hook_removal, "_native_target", lambda *_a, **_k: pytest.fail("older target path invoked"))
    if runtime_offers("native-hook-removal-full-report-v1"):
        native_report = hook_removal._full_native_report

        def require_full_report(*args, **kwargs):
            answer = native_report(*args, **kwargs)
            assert answer is not None
            return answer

        monkeypatch.setattr(hook_removal, "_full_native_report", require_full_report)
    context = _context(tmp_path)
    config = context.home_dir / ".claude" / "settings.json"
    config.parent.mkdir()
    config.write_text(json.dumps(_claude_settings()))
    original = config.read_bytes()
    store = GuardStore(context.guard_home)
    store.set_managed_install("claude-code", True, None, {}, "2026-11-18T00:00:00+00:00")
    revision = store.managed_install_revision()
    monkeypatch.setattr(hook_removal, "_legacy_target", lambda *_args, **_kwargs: pytest.fail("legacy path invoked"))

    report = remove_all_guard_hooks(context=context, store=store)

    assert report["status"] == "removed"
    assert report["remaining"] == []
    assert store.managed_install_revision() == revision + 1
    assert store.list_managed_installs()[0]["active"] is False
    journal = context.guard_home / "managed/codex/authority-mutations.jsonl"
    events = [json.loads(line) for line in journal.read_text().splitlines()]
    uninstall = [event for event in events if event["actor"] == "managed.uninstall"]
    assert uninstall[0]["operation"] == "begin"
    assert uninstall[-1]["operation"] == "committed"
    assert uninstall[0]["operation_id"] == uninstall[-1]["operation_id"]
    assert GUARD_COMMAND not in config.read_text()
    assert USER_COMMAND in config.read_text()
    backups = report["backups"]
    assert isinstance(backups, list) and len(backups) == 1
    copy = Path(str(backups[0]["backup_path"]))
    assert copy.read_bytes() == original
    records = list(copy.parent.glob(".recovery-*.json"))
    assert len(records) == 1
    mapping = json.loads(records[0].read_text())
    assert mapping["original_path"] == str(config)
    assert mapping["backup_path"] == str(copy)
