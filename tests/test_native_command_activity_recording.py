"""Native decisions reach activity storage without retrospective policy evaluation."""

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient
from codex_plugin_scanner.guard.store import GuardStore
from tests.native_pretool_edge_fixtures import canonical_receipt_bytes


def _command(writer: ResidentEvidenceClient, **fields: object) -> bool:
    """Exercise the native command wire, including defaults required by its digest."""
    return writer._queued(
        {
            "action": "submit_command_activity",
            "policy_action": None,
            "receipt_id": None,
            "prompted": False,
            "approval_reuse_status": "not-applicable",
            **fields,
        }
    )


def _writer(store: GuardStore) -> ResidentEvidenceClient:
    """The writer these tests record through, held by the resident.

    Every test that builds one takes ``native_hook_force`` first, so the
    caller-pinned runtime is the authority behind the handoff.
    """

    return ResidentEvidenceClient(store=store)


def _valid_native_receipt() -> dict[str, object]:
    receipt: dict[str, object] = {
        "schema": "guard-native-hook-decision-receipt.v1",
        "version": 1,
        "authority": "rust",
        "decision_id": "0" * 64,
        "request_id": "request-1",
        "request_digest": "a" * 64,
        "harness": "codex",
        "event_name": "PreToolUse",
        "payload_kind": "inline",
        "policy_generation": 1,
        "policy_digest": None,
        "rule_digest": None,
        "runtime_identity": None,
        "decision": "deny",
        "model_output_action": "not_applicable",
        "policy_action": "review",
        "observed_policy_action": None,
        "reason_code": "native_network_review",
        "workspace_bound": False,
        "source_ref_external_allowed": False,
        "reviewed_output_sha256": None,
        "observe_mode": False,
        "deadline_budget_ms": 100,
    }
    receipt["decision_id"] = hashlib.sha256(canonical_receipt_bytes(receipt)).hexdigest()
    return receipt


def test_receipt_retry_after_journal_refusal_reaches_storage_once(native_hook_force: Path, tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False, allow_system_keyring=False)
    writer = _writer(store)
    receipt = _valid_native_receipt()
    journal = store.guard_home / "runtime-hook-evidence.jsonl"

    def submit() -> bool:
        return writer.submit_hook_edge_evidence(
            receipt=receipt, receipt_recorded=False, activity=None, activity_recorded=False
        )

    def stored() -> int:
        with sqlite3.connect(store.path) as db:
            return db.execute(
                "SELECT count(*) FROM native_hook_decision_receipts WHERE decision_id = ?",
                (receipt["decision_id"],),
            ).fetchone()[0]

    try:
        # A directory at the journal path prevents the append on every platform.
        journal.mkdir()
        assert submit()
        deadline = time.monotonic() + 10
        while not writer.stats()["receipt_dropped"] and time.monotonic() < deadline:
            time.sleep(0.02)
        assert writer.stats()["receipt_dropped"] == 1
        assert stored() == 0
        journal.rmdir()
        assert submit()
        assert submit()
        stats = writer.stats()
        assert stats["receipt_accepted"] == 2
        assert stats["receipt_deduped"] == 1
    finally:
        writer.stop(timeout_seconds=5)
    assert stored() == 1


def test_post_crash_append_isolates_partial_lines(native_hook_force: Path, tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False, allow_system_keyring=False)
    writer = _writer(store)
    journal = store.guard_home / "runtime-hook-evidence.jsonl"
    preview = store.guard_home / "runtime-hook-evidence.preview.jsonl"
    payload = {"tool_call_id": "call_test_0123456789abcdef", "tool_input": {"command": "echo example"}}
    torn = b'{"record_id":"unfinished'
    try:
        assert writer.start()
        for path in (journal, preview):
            path.touch(mode=0o600)
            path.write_bytes(torn)
        # Keep the batch on disk until both files can be read as a restarting writer would.
        with sqlite3.connect(store.path) as db:
            db.execute("BEGIN IMMEDIATE")
            assert writer.submit_hook_edge_evidence(
                receipt=None,
                receipt_recorded=False,
                activity={
                    "harness": "codex",
                    "payload": payload,
                    "response": {"policy_action": "warn"},
                    "settled": True,
                },
                activity_recorded=False,
            )
            deadline = time.monotonic() + 5
            while not preview.read_bytes().endswith(b"\n") and time.monotonic() < deadline:
                time.sleep(0.01)
            activity_snapshot = journal.read_bytes()
            preview_snapshot = preview.read_bytes()
    finally:
        assert writer.stop(timeout_seconds=5)
    activity_lines = activity_snapshot.splitlines()
    preview_lines = preview_snapshot.splitlines()
    assert activity_lines[0] == preview_lines[0] == torn
    assert len(activity_lines) == len(preview_lines) == 2
    assert json.loads(activity_lines[1])["record_id"] == json.loads(preview_lines[1])["record_id"]
    assert b"echo example" not in activity_lines[1]
    recovered = GuardStore(tmp_path / "restarted", prime_policy_integrity=False, allow_system_keyring=False)
    for name, snapshot in ((journal.name, activity_snapshot), (preview.name, preview_snapshot)):
        destination = recovered.guard_home / name
        destination.touch(mode=0o600)
        destination.write_bytes(snapshot)
    restarted = _writer(recovered)
    try:
        assert restarted.start()
    finally:
        assert restarted.stop(timeout_seconds=5)
    for home in (store, recovered):
        with sqlite3.connect(home.path) as db:
            rows = db.execute("SELECT invocation_preview FROM command_activity_invocation").fetchall()
        assert rows == [("echo example",)]


def test_post_tool_journal_recovery_at_shutdown(native_hook_force: Path, tmp_path: Path) -> None:
    _check_post_tool_drain(tmp_path, recover=True)


def test_post_tool_journal_refusal_at_shutdown(native_hook_force: Path, tmp_path: Path) -> None:
    _check_post_tool_drain(tmp_path, recover=False)


def _check_post_tool_drain(tmp_path: Path, *, recover: bool) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False, allow_system_keyring=False)
    writer = _writer(store)
    journal = store.guard_home / "runtime-hook-evidence.jsonl"
    payload = {"tool_call_id": "call_test_0123456789abcdef", "tool_input": {"command": "echo example"}}
    try:
        assert writer.submit_hook_edge_evidence(
            receipt=None,
            receipt_recorded=False,
            activity={"harness": "codex", "payload": payload, "response": {"policy_action": "warn"}, "settled": True},
            activity_recorded=False,
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if writer.stats()["processed"]:
                try:
                    if journal.stat().st_size == 0:
                        break
                except FileNotFoundError:
                    break
            time.sleep(0.02)
        assert writer.stats()["processed"] == 1
        if journal.exists():
            assert journal.stat().st_size == 0
            journal.unlink()
        journal.mkdir()
        assert writer.submit_post_tool_activity(harness="codex", event="PostToolUse", payload=payload)
        deadline = time.monotonic() + 10
        while writer.stats()["failures"] < 2 and not writer.stats()["dropped"] and time.monotonic() < deadline:
            time.sleep(0.02)
        assert writer.stats()["failures"] >= 2
        assert writer.stats()["dropped"] == 0
        if recover:
            journal.rmdir()
    finally:
        drained = writer.stop(timeout_seconds=5 if recover else 0.5)
    assert drained is recover
    with sqlite3.connect(store.path) as db:
        rows = db.execute("SELECT policy_action, execution_status FROM command_activity").fetchall()
    assert rows == [("warn", "confirmed_success" if recover else "allowed_unconfirmed")]


def test_native_receipt_link_records_the_edge_receipt() -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker_native import HookWorkerNativeMixin

    host = SimpleNamespace()
    # The edge checked the receipt before it answered; only a non-mapping is refused here.
    assert HookWorkerNativeMixin._record_native_decision_receipt(host, ["not", "a", "receipt"]) is None
    receipt = _valid_native_receipt()
    result = HookWorkerNativeMixin._record_native_decision_receipt(host, receipt)
    assert result is receipt
    assert HookWorkerNativeMixin._record_native_decision_receipt(host, None) is None


class _ReceiptWriter:
    """Records receipt submissions; every other evidence call is accepted."""

    supports_final_pre_tool_activity = False
    supports_hook_edge_evidence = True

    def __init__(self) -> None:
        self.receipts: list[object] = []

    def submit_native_decision_receipt(self, *, receipt: object) -> bool:
        self.receipts.append(receipt)
        return True

    def submit_pre_tool_activity(self, **_kwargs: object) -> bool:
        return True

    def submit_hook_edge_evidence(
        self,
        *,
        receipt: object,
        receipt_recorded: bool,
        activity: object,
        activity_recorded: bool,
    ) -> bool:
        if receipt is not None and not receipt_recorded:
            self.submit_native_decision_receipt(receipt=receipt)
        if isinstance(activity, dict) and not activity_recorded:
            self.submit_pre_tool_activity(**activity)
        return True

    def submit_post_tool_activity(self, **_kwargs: object) -> bool:
        return True


@pytest.mark.parametrize("recorded", [True, False, None])
def test_the_daemon_submits_the_receipt_only_when_the_edge_did_not_queue_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorded: bool | None
) -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker

    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    (guard_home / "config.toml").write_text('mode = "observe"\nprotection_posture = "watch"\n', encoding="utf-8")
    receipt = _valid_native_receipt()
    asked: dict[str, object] = {}

    def edge(*_args: object, **kwargs: object) -> dict[str, object]:
        asked.update(kwargs)
        answer: dict[str, object] = {
            "event_name": "PreToolUse",
            "harness": "codex",
            "result": {
                "authority": "rust",
                "decision": "deny",
                "minimum_action": "block",
                "policy_action": "block",
                "reason_code": "native_destructive_command",
                "reason": "HOL Guard blocked a destructive command before execution.",
                "explicitly_benign": False,
            },
            "harness_response": {"decision": "allow", "policy_action": "warn"},
            "receipt": receipt,
        }
        if recorded is not None:
            answer["receipt_recorded"] = recorded
        return answer

    monkeypatch.setattr("codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native", edge)
    writer = _ReceiptWriter()
    worker = HookWorker(store=GuardStore(guard_home), activity_writer=writer)  # pyright: ignore[reportArgumentType]
    monkeypatch.setattr(worker, "_native_policy_snapshot", lambda _workspace, **_kwargs: {"mode": "observe"})
    try:
        worker.review_http_payload(
            payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "rm -rf /"}},
            params={},
            default_harness="codex",
            home_dir=tmp_path / "home",
            guard_home=guard_home,
            workspace=tmp_path / "workspace",
        )
    finally:
        worker.close()
    # A daemon with a writer always asks the edge to queue the receipt.
    assert asked["record_receipt"] is True
    assert writer.receipts == ([] if recorded else [receipt])


@pytest.mark.parametrize("recorded", [True, False, None])
@pytest.mark.parametrize("receipt_recorded", [True, False])
def test_the_daemon_records_a_post_tool_activity_only_when_the_edge_did_not_queue_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorded: bool | None, receipt_recorded: bool
) -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker

    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    (guard_home / "config.toml").write_text('mode = "observe"\nprotection_posture = "watch"\n', encoding="utf-8")
    asked: dict[str, object] = {}
    receipt = _valid_native_receipt()
    payload: dict[str, object] = {"hook_event_name": "PostToolUse", "tool_input": {"command": "pwd"}}

    def edge(*_args: object, **kwargs: object) -> dict[str, object]:
        asked.update(kwargs)
        answer: dict[str, object] = {
            "event_name": "PostToolUse",
            "harness": "codex",
            "result": {
                "authority": "rust",
                "decision": "allow",
                "minimum_action": "allow",
                "policy_action": "allow",
                "reason_code": "native_post_tool_observed",
                "reason": "HOL Guard recorded the completed tool call.",
                "explicitly_benign": False,
            },
            "harness_response": {"decision": "allow", "policy_action": "allow"},
            "receipt": receipt,
            "receipt_recorded": receipt_recorded,
        }
        if recorded is not None:
            answer["activity_recorded"] = recorded
        return answer

    monkeypatch.setattr("codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native", edge)
    writer = _ReceiptWriter()
    handoffs: list[dict[str, object]] = []
    monkeypatch.setattr(
        writer, "submit_post_tool_edge_evidence", lambda **kwargs: handoffs.append(kwargs), raising=False
    )
    worker = HookWorker(store=GuardStore(guard_home), activity_writer=writer)  # pyright: ignore[reportArgumentType]
    monkeypatch.setattr(worker, "_native_policy_snapshot", lambda _workspace, **_kwargs: {"mode": "observe"})
    try:
        worker.review_http_payload(
            payload=payload,
            params={},
            default_harness="codex",
            home_dir=tmp_path / "home",
            guard_home=guard_home,
            workspace=tmp_path / "workspace",
        )
    finally:
        worker.close()
    assert asked["record_activity"] is True
    expected_payload = None if recorded else asked["payload"]
    expected_receipt = None if receipt_recorded else receipt
    expected = {"harness": "codex", "payload": expected_payload, "receipt": expected_receipt}
    assert handoffs == ([] if recorded and receipt_recorded else [expected])
    assert writer.receipts == []


def test_the_worker_does_not_submit_post_tool_evidence_after_an_uncertain_edge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard.hook_review import hook_worker_native as native_worker

    def lost_reply(_host, *, post_tool_evidence, **_kwargs):
        post_tool_evidence.mark_uncertain()
        return None, False

    def unexpected_evidence(**_kwargs):
        pytest.fail("an uncertain edge must not resubmit post-tool evidence")

    monkeypatch.setattr(native_worker, "dispatch_native_review", lost_reply)
    monkeypatch.setattr(native_worker, "superseded_post_tool_snapshot", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(native_worker, "_record_unavailable_native", lambda *_args, **_kwargs: {"continue": True})
    host = SimpleNamespace(_record_post_tool_activity=unexpected_evidence)
    assert native_worker.HookWorkerNativeMixin._review_native_edge_with_snapshot(
        host,
        payload={"hook_event_name": "PostToolUse"},
        harness="claude-code",
        event_name="PostToolUse",
        default_harness="claude-code",
        home_dir=tmp_path,
        guard_home=tmp_path,
        workspace=None,
        deadline=None,
        policy_snapshot=None,
        recording_only=False,
    ) == ({"continue": True}, False)


@pytest.mark.parametrize("recorded", [True, False, None])
def test_the_daemon_records_a_pre_tool_activity_only_when_the_edge_did_not_queue_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorded: bool | None
) -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker

    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    (guard_home / "config.toml").write_text('mode = "observe"\nprotection_posture = "watch"\n', encoding="utf-8")

    def edge(*_args: object, **_kwargs: object) -> dict[str, object]:
        # Watch returns a recorded-only block as the edge rendered it.
        answer: dict[str, object] = {
            "event_name": "PreToolUse",
            "harness": "codex",
            "result": {
                "authority": "rust",
                "decision": "deny",
                "minimum_action": "block",
                "policy_action": "block",
                "reason_code": "native_destructive_command",
                "reason": "HOL Guard blocked a destructive command before execution.",
                "explicitly_benign": False,
            },
            "harness_response": {"decision": "allow", "policy_action": "warn"},
            "receipt": _valid_native_receipt(),
            "receipt_recorded": True,
        }
        if recorded is not None:
            answer["activity_recorded"] = recorded
        return answer

    monkeypatch.setattr("codex_plugin_scanner.guard.hook_review.hook_worker.review_raw_hook_native", edge)
    activities: list[object] = []
    writer = _ReceiptWriter()
    writer.submit_pre_tool_activity = lambda **kwargs: activities.append(kwargs["response"]["policy_action"]) or True  # pyright: ignore[reportAttributeAccessIssue]
    worker = HookWorker(store=GuardStore(guard_home), activity_writer=writer)  # pyright: ignore[reportArgumentType]
    monkeypatch.setattr(worker, "_native_policy_snapshot", lambda _workspace, **_kwargs: {"mode": "observe"})
    try:
        response = worker.review_http_payload(
            payload={"hook_event_name": "PreToolUse", "tool_input": {"command": "rm -rf /"}},
            params={},
            default_harness="codex",
            home_dir=tmp_path / "home",
            guard_home=guard_home,
            workspace=tmp_path / "workspace",
        )
    finally:
        worker.close()
    assert response["policy_action"] == "warn"
    # An edge that queued the activity behind its receipt says so; the daemon
    # records it otherwise, including for an older resident that never says.
    assert activities == ([] if recorded else ["warn"])


def test_pre_tool_activity_uses_the_rust_edge_handoff() -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_native_evidence as evidence

    calls: list[dict[str, object]] = []

    class _FinalWriter:
        supports_hook_edge_evidence = True

        def submit_hook_edge_evidence(self, **kwargs: object) -> bool:
            calls.append(kwargs)
            return True

    writer = _FinalWriter()
    host = SimpleNamespace(activity_writer=writer)

    response = evidence._record_native_pre_activity(
        host,
        "codex",
        {"tool_name": "Bash"},
        {"policy_action": "warn", "prompted": False},
        {"decision_id": "decision-1"},
    )

    assert response["policy_action"] == "warn"
    assert calls == [
        {
            "receipt": {"decision_id": "decision-1"},
            "receipt_recorded": False,
            "activity": {
                "harness": "codex",
                "payload": {"tool_name": "Bash"},
                "response": {"policy_action": "warn", "prompted": False},
                "settled": True,
            },
            "activity_recorded": False,
        }
    ]


@pytest.mark.parametrize("replace_resident", [False, True])
def test_edge_handoff_links_a_previously_recorded_receipt_once(
    native_hook_force: Path, tmp_path: Path, replace_resident: bool
) -> None:
    from codex_plugin_scanner.guard.hook_review import hook_worker_native_evidence as evidence
    from scripts.native_slo_session import stop_native_resident

    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    writer = _writer(store)
    host = type("Host", (), {"activity_writer": writer})()
    receipt = _valid_native_receipt()
    payload = {"tool_name": "Bash", "tool_use_id": "call-1", "tool_input": {"command": "echo evidence"}}
    try:
        evidence.submit_edge_receipt(host, receipt, recorded=False)
        if replace_resident:
            assert writer.stats()["receipt_accepted"] == 1
            assert writer.stop(timeout_seconds=5)
            with sqlite3.connect(store.path) as connection:
                assert connection.execute("select decision_id from native_hook_decision_receipts").fetchall() == [
                    (receipt["decision_id"],)
                ]
            result = stop_native_resident(native_hook_force, store.guard_home, write_diagnostic=False)
            assert result.diagnostic["status"] == "contained"
        for already_recorded in (False, True):
            evidence._record_native_pre_activity(
                host,
                "codex",
                payload,
                {"policy_action": "warn"},
                receipt,
                receipt_recorded=True,
                recorded=already_recorded,
            )
        stats = writer.stats()
        assert stats["receipt_accepted"] == (0 if replace_resident else 1)
        assert stats["receipt_deduped"] == 0
    finally:
        assert writer.stop(timeout_seconds=5)
    with sqlite3.connect(store.path) as connection:
        rows = connection.execute("select receipt_id from command_activity").fetchall()
    assert rows == [(receipt["decision_id"],)]


@pytest.mark.parametrize(
    ("harness", "id_field", "input_field"),
    [
        ("codex", "tool_call_id", "tool_input"),
        ("grok", "toolUseId", "toolInput"),
        ("zcode", "tool_use_id", "tool_input"),
    ],
)
def test_native_pre_and_post_keep_authoritative_decision(
    native_hook_force: Path,
    tmp_path: Path,
    harness: str,
    id_field: str,
    input_field: str,
) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    writer = _writer(store)
    payload = {id_field: "call_test_0123456789abcdef", input_field: {"command": "echo example"}}
    try:
        assert writer.submit_hook_edge_evidence(
            receipt=None,
            receipt_recorded=False,
            activity={"harness": harness, "payload": payload, "response": {"policy_action": "warn"}, "settled": True},
            activity_recorded=False,
        )
        assert writer.submit_post_tool_activity(
            harness=harness,
            event="PostToolUse",
            payload=payload,
        )
        assert writer.submit_hook_edge_evidence(
            receipt=None,
            receipt_recorded=False,
            activity={"harness": harness, "payload": payload, "response": {"policy_action": "warn"}, "settled": True},
            activity_recorded=False,
        )
    finally:
        assert writer.stop(timeout_seconds=5)
    with sqlite3.connect(store.guard_home / "guard.db") as connection:
        rows = connection.execute(
            "SELECT policy_action, execution_status, parse_confidence, decision_reason_code FROM command_activity"
        ).fetchall()
    assert rows == [("warn", "confirmed_success", None, "policy")]
    with sqlite3.connect(store.guard_home / "guard.db") as connection:
        preview = connection.execute("select invocation_preview from command_activity_invocation").fetchone()
    assert preview == ("echo example",)
    journal_path = store.guard_home / "runtime-hook-evidence.jsonl"
    if journal_path.exists():
        assert "echo example" not in journal_path.read_text(encoding="utf-8")
    sidecar_path = store.guard_home / "runtime-hook-evidence.preview.jsonl"
    if sidecar_path.exists():
        assert "echo example" not in sidecar_path.read_text(encoding="utf-8")
    assert writer.stats()["failures"] == 0


def test_approved_retry_preserves_prevented_attempt(native_hook_force: Path, tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    writer = _writer(store)
    payload = {"toolUseId": "call_test_0123456789abcdef", "toolInput": {"command": "echo example"}}
    try:
        for action in ("review", "review", "allow"):
            assert _command(
                writer,
                harness="grok",
                event="PreToolUse",
                payload=payload,
                succeeded=True,
                policy_action=action,
                prompted=action == "review",
                approval_reuse_status="accepted" if action == "allow" else "not-applicable",
            )
        assert _command(
            writer,
            harness="grok",
            event="PostToolUse",
            payload=payload,
            succeeded=True,
        )
    finally:
        assert writer.stop(timeout_seconds=5)
    with sqlite3.connect(store.guard_home / "guard.db") as connection:
        rows = connection.execute(
            "SELECT policy_action, execution_status FROM command_activity ORDER BY policy_action"
        ).fetchall()
    assert rows == [("allow", "confirmed_success"), ("review", "prevented")]
    assert writer.stats()["failures"] == 0


def test_pre_without_decision_never_becomes_execution(native_hook_force: Path, tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    writer = _writer(store)
    try:
        assert not _command(
            writer,
            harness="grok",
            event="PreToolUse",
            payload={"command": "echo example"},
            succeeded=True,
        )
    finally:
        assert writer.stop(timeout_seconds=5)
    assert store.count_command_activities() == 0


def test_incompatible_approval_metadata_is_not_queued(native_hook_force: Path, tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    writer = _writer(store)
    try:
        assert not _command(
            writer,
            harness="grok",
            event="PreToolUse",
            payload={"command": "echo example"},
            succeeded=True,
            policy_action="allow",
            prompted=True,
            approval_reuse_status="accepted",
        )
    finally:
        assert writer.stop(timeout_seconds=5)
    assert writer.stats()["failures"] == 0
    assert store.count_command_activities() == 0


@pytest.mark.parametrize("action", ["review", "block", "warn", "allow"])
def test_native_restrictive_decisions_keep_receipt_and_prompt(
    native_hook_force: Path, tmp_path: Path, action: str
) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    writer = _writer(store)
    try:
        assert _command(
            writer,
            harness="grok",
            event="PreToolUse",
            payload={"command": "echo example"},
            succeeded=False,
            policy_action=action,
            receipt_id="native-receipt-example",
            prompted=action == "review",
            approval_reuse_status="accepted" if action == "allow" else "not-applicable",
        )
    finally:
        assert writer.stop(timeout_seconds=5)
    with sqlite3.connect(store.guard_home / "guard.db") as connection:
        row = connection.execute(
            "SELECT policy_action, receipt_id, prompted, approval_reuse_status FROM command_activity"
        ).fetchone()
    assert row == (
        action,
        "native-receipt-example",
        int(action == "review"),
        "accepted" if action == "allow" else "not-applicable",
    )
    assert writer.stats()["failures"] == 0
