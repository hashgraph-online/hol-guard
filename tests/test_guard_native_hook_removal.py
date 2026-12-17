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


def _store(source: str) -> GuardStore:
    stub = cast(object, SimpleNamespace(guard_source=source))
    return cast("GuardStore", stub)


@pytest.fixture(autouse=True)
def _older_interruption_protocol(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import hook_removal_workflow

    monkeypatch.setattr(hook_removal_workflow, "supports_interrupted_report", lambda: False)
    monkeypatch.setattr(hook_removal_workflow, "supports_removal_controller", lambda: False)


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

    monkeypatch.setattr(hook_removal_preflight, "prepare_removal", lambda *_a, **_k: (plans, None))
    monkeypatch.setattr(hook_removal, "_native_target", lambda *_a, **_k: pytest.fail("mutation replayed"))
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal_workflow, "ask", step)
    monkeypatch.setattr(hook_removal_workflow, "finish_removal_workflow", finish)
    monkeypatch.setattr(hook_removal_workflow, "abandoned_removal_workflow", lambda *_a, **_k: None)

    store = _store("default")
    report = remove_all_guard_hooks(context=context, store=store)
    assert report["status"] == "partial"
    assert calls == (["claude-code"] if lost_on == "claude-code" else ["claude-code", "codex"])
    if finish_lost:
        expected = ["error", "skipped", "skipped"] if lost_on == "claude-code" else ["ok", "error", "skipped"]
        rows = report["harnesses"]
        assert isinstance(rows, list)
        assert [row["adapter_uninstall"] for row in rows] == expected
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

    def finish(
        _context: HarnessContext, workflow: dict[str, object], *, transport_error: str | None
    ) -> dict[str, object]:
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

    monkeypatch.setattr(hook_removal_preflight, "prepare_removal", lambda *_a, **_k: (plans, None))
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

    store = _store("default")
    assert remove_all_guard_hooks(context=context, store=store) is expected
    assert len(recoveries) == 1
    if target_reply_lost:
        assert dispatches == ["claude-code", "codex"]
        assert finishes == ["TimeoutError: target reply lost"]
    else:
        assert dispatches == ["claude-code", "codex", "cursor"]
        assert finishes == [None, "TimeoutError: finish reply lost"]


@pytest.mark.parametrize("interrupted_report", [True, False])
def test_removal_recovers_a_committed_reply_without_resuming(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupted_report: bool
) -> None:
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
        assert command == "hook-removal-sweep" and request["op"] == "finish-report"
        receipt = {
            **hook_removal_sweep._roots(context),
            "guard_home": str(context.guard_home),
            "receipt_workflow": prefix,
            "receipt_id": calls[-1][1],
        }
        if interrupted_report:
            assert feature == "native-hook-removal-interrupted-report-v1"
            assert request["finish_report"] == {
                "interrupted_workflow": receipt,
                "transport_error": "TimeoutError: reply lost after commit",
            }
        else:
            assert feature == "native-hook-removal-progress-receipt-v1"
            assert request["finish_report"] == receipt
        return expected

    monkeypatch.setattr(hook_removal_preflight, "prepare_removal", lambda *_a, **_k: (plans, None))
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: True)
    monkeypatch.setattr(hook_removal_workflow, "supports_interrupted_report", lambda: interrupted_report)
    monkeypatch.setattr(hook_removal_workflow, "_native_target_facts", lambda *_a: {})
    monkeypatch.setattr(hook_removal_workflow, "ask", step)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", recover)
    monkeypatch.setattr(
        hook_removal_workflow, "finish_removal_workflow", lambda *_a, **_k: pytest.fail("finished after a lost reply")
    )
    store = _store("default")
    assert remove_all_guard_hooks(context=context, store=store) is expected
    assert [harness for harness, _ in calls] == ["claude-code", "codex"]
    assert len({receipt for _, receipt in calls}) == 1


@pytest.mark.parametrize("verifier", [True, False])
def test_no_launcher_progress_never_dispatches_or_claims_a_backup(tmp_path, monkeypatch, verifier):
    from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep, hook_removal_workflow

    plans = [hook_removal.HarnessPlan("codex", hook_count=1)]
    monkeypatch.setattr(hook_removal_preflight, "prepare_removal", lambda *_a, **_k: (plans, None))
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: False)
    monkeypatch.setattr(hook_removal, "_supports_native_targets", lambda: True)
    monkeypatch.setattr(hook_removal, "_native_target", lambda *_a, **_k: pytest.fail("unexpected write"))
    monkeypatch.setattr(hook_removal_workflow, "supports_report_check", lambda: verifier)

    def no_progress(*_args, **_kwargs):
        assert verifier, "missing report verification must stop before advancement"
        return None

    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", no_progress)
    store = _store("caller")
    report = remove_all_guard_hooks(context=_context(tmp_path), store=store)
    assert report["status"] == "partial"
    assert report["backup_dir"] is None
    assert report["backups"] == []


@pytest.mark.parametrize("verified", [True, False])
def test_launcher_downgrade_checks_the_standalone_reply_without_repeating_finish(tmp_path, monkeypatch, verified):
    from codex_plugin_scanner.guard import hook_removal_sweep as sweep

    calls = []
    report = {"status": "removed"}

    def answer(feature, command, request, **kwargs):
        calls.append(request["op"])
        if request["op"] == "finish-report":
            assert "verify_report" not in request["finish_report"]
            return report
        assert feature == "native-hook-removal-report-check-v1"
        assert request["report_check"]["report"] is report
        return {"verified": verified}

    monkeypatch.setattr(sweep, "runtime_offers", lambda name: name == "native-hook-removal-report-check-v1")
    monkeypatch.setattr(sweep, "runtime_answer", answer)
    context = _context(tmp_path)
    if verified:
        assert sweep.finish_removal_workflow(context, {}, transport_error=None, verify_report=True) is report
    else:
        with pytest.raises(sweep.SweepUnavailableError):
            sweep.finish_removal_workflow(context, {}, transport_error=None, verify_report=True)
    assert calls == ["finish-report", "check-report"]


@pytest.fixture
def progress_launcher():
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-hook-removal-next-target-v1"):
        pytest.skip("requires a launcher with hook removal progress support")
    if not runtime_offers("native-hook-removal-verified-finish-v1"):
        pytest.skip("requires a launcher with hook removal report verification")


@pytest.mark.usefixtures("progress_launcher")
@pytest.mark.parametrize("failure", ["lost-target", "lost-plan", "wrong-target", "lost-exclusions", "malformed-report"])
def test_older_resident_keeps_progress_without_replaying_a_target(tmp_path, monkeypatch, failure):
    from codex_plugin_scanner.guard import hook_removal, hook_removal_sweep, hook_removal_workflow

    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan(harness, hook_count=1) for harness in ("claude-code", "codex", "cursor")]
    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    directory = context.guard_home / "backups" / "hook-removal-20261211T000000Z"
    directory.mkdir(parents=True)
    copy = directory / "claude-code-settings"
    copy.write_text("original")
    copied = {
        "harness": "claude-code",
        "original_path": str(tmp_path / "settings"),
        "backup_path": str(copy),
        "sha256": "a" * 64,
    }
    calls: list[tuple[str, list[str]]] = []
    real_answer = hook_removal_sweep.runtime_answer

    def target(_context, _store, harness: str, *, skip: list[str], **_kwargs):
        calls.append((harness, skip))
        if harness == "codex":
            raise TimeoutError("native reply lost")
        assert harness == "claude-code"
        return {"adapter_uninstall": "ok", "swept_hook_count": 1, "sweep_errors": []}, [copied]

    def answer(feature, command, request, **kwargs):
        if request["op"] == "next-target" and calls:
            if failure == "wrong-target":
                return {"next_harness": "claude-code", "skip": [], "workflow": {}}
            if failure == "lost-exclusions":
                reply = real_answer(feature, command, request, **kwargs)
                assert reply is not None
                return {**reply, "skip": []}
            if failure == "lost-plan":
                return None
        if feature == "native-hook-removal-verified-finish-v1":
            key = "transport_error" if failure in {"lost-target", "malformed-report"} else "advancement_error"
            assert request["finish_report"][key]
            assert request["finish_report"]["verify_report"] is True
            if failure == "malformed-report":
                return {"status": "partial", "harnesses": [], "backups": [{}]}
        return real_answer(feature, command, request, **kwargs)

    monkeypatch.setattr(hook_removal_preflight, "prepare_removal", lambda *_a, **_k: (plans, None))
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: False)
    monkeypatch.setattr(hook_removal, "_supports_native_targets", lambda: True)
    monkeypatch.setattr(hook_removal, "_native_target", target)
    monkeypatch.setattr(hook_removal_sweep, "runtime_answer", answer)
    store = _store("caller")
    result = remove_all_guard_hooks(context=context, store=store, now=now)

    assert result["status"] == "partial"
    rows = result["harnesses"]
    assert isinstance(rows, list)
    dispatched = failure in {"lost-target", "malformed-report"}
    assert [row["adapter_uninstall"] for row in rows] == ["ok", "error" if dispatched else "skipped", "skipped"]
    if not dispatched:
        assert result["workflow_error"]
        assert result["removed_hook_count"] == 3
        assert rows[1]["backup_error"]
        assert "adapter_error" not in rows[1]
    assert result["backups"] == [{key: value for key, value in copied.items() if key != "sha256"}]
    assert copy.read_text() == "original"
    expected = [("claude-code", [])]
    if failure in {"lost-target", "malformed-report"}:
        expected.append(("codex", [copied["original_path"]]))
    assert calls == expected


@pytest.mark.usefixtures("progress_launcher")
@pytest.mark.parametrize("reply_lost", [False, True])
def test_native_finish_removal_does_not_run_a_second_backup_finalizer(tmp_path, monkeypatch, reply_lost):
    from codex_plugin_scanner.guard import hook_removal, hook_removal_workflow

    context = _context(tmp_path)
    plans = [hook_removal.HarnessPlan("claude-code", hook_count=1)]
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
    finalized = []
    native_finish = hook_removal_workflow.finish_removal_workflow

    def finish(_context, workflow, *, transport_error, verify_report, advancement_error):
        assert verify_report and advancement_error is None
        if transport_error is not None:
            assert reply_lost
            return native_finish(_context, workflow, transport_error=transport_error, verify_report=True)
        assert workflow["entries"] == entries
        finalized.append(workflow)
        unchanged.unlink()
        if reply_lost:
            raise TimeoutError("reply lost")
        return {
            "dry_run": False,
            "status": "removed",
            "removed_hook_count": 1,
            "affected_harness_count": 1,
            "remaining": [],
            "harnesses": workflow["results"],
            "backup_dir": str(directory),
            "backups": [kept],
            "reinstall_command": hook_removal.REINSTALL_COMMAND,
        }

    monkeypatch.setattr(hook_removal_preflight, "prepare_removal", lambda *_a, **_k: (plans, None))
    monkeypatch.setattr(hook_removal_workflow, "supports_native_workflow", lambda: False)
    monkeypatch.setattr(hook_removal, "_supports_native_targets", lambda: True)
    monkeypatch.setattr(hook_removal, "_native_target", lambda *_a, **_k: ({"adapter_uninstall": "ok"}, entries))
    monkeypatch.setattr(hook_removal_workflow, "finish_removal_workflow", finish)
    store = _store("caller")
    report = remove_all_guard_hooks(context=context, store=store, now=now)
    assert len(finalized) == 1
    assert report["status"] == ("partial" if reply_lost else "removed")
    assert report["removed_hook_count"] == 1
    assert report["remaining"] == []
    assert report["harnesses"] == finalized[0]["results"]
    assert report["backups"] == [kept]
    assert not unchanged.exists()
    assert surviving.read_bytes() == b'{"original":true}'


def test_native_target_preserves_managed_uninstall_fields_and_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import hook_removal, native_harness_client, native_install_facts, native_owned

    context = _context(tmp_path)
    store = _store("caller")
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
    from codex_plugin_scanner.guard.hook_removal_sweep import supports_removal_controller
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-hook-removal-preflight-v1"):
        pytest.skip("runtime does not support native removal preflight")
    if not hook_removal_workflow.supports_native_workflow() and not hook_removal._supports_native_targets():
        pytest.skip("runtime does not support the native removal target")
    if hook_removal_workflow.supports_native_workflow():
        monkeypatch.setattr(hook_removal, "_native_target", lambda *_a, **_k: pytest.fail("older target path invoked"))
        if runtime_offers("native-hook-removal-controller-v1"):
            assert supports_removal_controller()
            monkeypatch.setattr(hook_removal_workflow, "supports_removal_controller", lambda: True)
            monkeypatch.setattr(
                hook_removal_workflow, "ask", lambda *_a, **_k: pytest.fail("Python target loop invoked")
            )
    context = _context(tmp_path)
    config = context.home_dir / ".claude" / "settings.json"
    config.parent.mkdir()
    config.write_text(json.dumps(_claude_settings()))
    original = config.read_bytes()
    store = GuardStore(context.guard_home)
    store.set_managed_install("claude-code", True, None, {}, "2026-11-18T00:00:00+00:00")
    revision = store.managed_install_revision()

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
