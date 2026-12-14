"""A worker retry reuses the durable send outcome without notifying the chat twice."""

from pathlib import Path

import pytest

from codex_plugin_scanner.guard.continuation_contract import ContinuationOffer
from codex_plugin_scanner.guard.continuation_worker import StoreContinuationPlan, run_store_continuation_plan
from codex_plugin_scanner.guard.store import GuardStore
from tests.codex_app_server_fake import codex_app_server
from tests.test_guard_codex_resume_endpoints import _request, _seed_codex_operation


def test_worker_projects_one_send_and_one_replay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard-home")
    now = "2026-05-19T10:00:00+00:00"
    store.add_approval_request(_request("worker"), now)
    offer = ContinuationOffer(
        correlation_id="gcr_00000000-0000-4000-8000-000000000001",
        harness="codex",
        capability="session-resume",
        opaque_target_id="target-worker",
        original_hook_attached=False,
    )
    plan = StoreContinuationPlan(str(store.guard_home), "worker", now)

    def unexpected_projection(*_args: object, **_kwargs: object) -> None:
        pytest.fail("the worker must not revalidate a completed send against the default home")

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.continuation_contract.application_projection", unexpected_projection
    )
    with codex_app_server() as server:
        _seed_codex_operation(
            store, request_id="worker", socket_path=server.socket_path, status="approval_wait_timeout"
        )
        store.resolve_approval_request(
            "worker", resolution_action="allow", resolution_scope="artifact", reason="reviewed", resolved_at=now
        )
        with monkeypatch.context() as blocked:
            blocked.setattr("codex_plugin_scanner.guard.continuation_worker.GuardStore", unexpected_projection)
            refused = run_store_continuation_plan(plan, offer, "block", 5.0)
            missing = tmp_path / "unprepared"
            with pytest.raises(RuntimeError, match="continuation_worker_unavailable"):
                run_store_continuation_plan(
                    StoreContinuationPlan(str(missing), "worker", now), offer, "allow_once", 5.0
                )
            assert not missing.exists()
        assert refused.status == "manual_retry_required"
        assert not server.continuations()
        first = run_store_continuation_plan(plan, offer, "allow_once", 5.0)
        second = run_store_continuation_plan(plan, offer, "allow_once", 5.0)
        assert len(server.continuations()) == 1
    assert first.status == "resumed"
    assert second.status == "already_resumed"
    assert first.correlation_id == second.correlation_id == offer.correlation_id
    assert first.evidence_id != second.evidence_id
