"""Tests for T740-T745: daemon repair, performance, docs smoke, and red-team smoke."""

from __future__ import annotations

import sqlite3
import time
import uuid

import pytest

from codex_plugin_scanner.guard.models import GuardApprovalRequest
from codex_plugin_scanner.guard.native_daemon_manage import repair_approval_center_locator
from codex_plugin_scanner.guard.store import GuardStore
from tests.native_approval_writes import (
    add_approval_request,
    native_approval_connection,
    seed_pending_approval_rows,
)
from tests.policy_store_support import resolve_policy


def _make_conn() -> sqlite3.Connection:
    return native_approval_connection()


def _make_request(
    *,
    harness: str = "codex",
    artifact_id: str | None = None,
    workspace: str | None = "ws-a",
    launch_target: str | None = "run tool",
) -> GuardApprovalRequest:
    rid = str(uuid.uuid4())
    aid = artifact_id or f"codex:project:tool-{uuid.uuid4().hex[:8]}"
    return GuardApprovalRequest(
        request_id=rid,
        harness=harness,
        artifact_id=aid,
        artifact_name="tool",
        artifact_hash="hash-abc",
        policy_action="require-reapproval",
        recommended_scope="artifact",
        changed_fields=("tool_action_request",),
        source_scope="project",
        config_path="/tmp/config.toml",
        workspace=workspace,
        launch_target=launch_target,
        review_command=f"hol-guard approvals approve {rid}",
        approval_url=f"http://127.0.0.1:5474/approvals/{rid}",
    )


class TestDaemonRepairPreservesPendingApprovals:
    """T740: stale locator repair does not lose pending approvals."""

    def test_repair_clears_locator_but_preserves_store(self, tmp_path) -> None:
        guard_home = tmp_path / "guard-home"
        store = GuardStore(guard_home)

        req = _make_request()
        store.add_approval_request(req, "2026-01-01T00:00:00Z")

        locator_path = guard_home / "approval-center-locator.json"
        locator_path.parent.mkdir(parents=True, exist_ok=True)
        locator_path.write_text('{"pid": 9999999, "daemon_url": "http://127.0.0.1:9999"}', encoding="utf-8")

        result = repair_approval_center_locator(guard_home)

        assert result["repaired"] is True
        assert not locator_path.exists(), "Stale locator must be removed after repair"
        pending = store.list_approval_requests()
        assert len(pending) == 1, f"Pending approval must be preserved after repair, got {len(pending)}"
        assert pending[0]["request_id"] == req.request_id

    def test_repair_without_locator_is_idempotent(self, tmp_path) -> None:
        guard_home = tmp_path / "guard-home"
        store = GuardStore(guard_home)
        store.add_approval_request(_make_request(), "2026-01-01T00:00:00Z")

        result = repair_approval_center_locator(guard_home)

        assert result["repaired"] is True
        assert len(store.list_approval_requests()) == 1


class TestNormalizedIdentityLookupPerformance:
    """T741: approval lookup by normalized identity stays under 50 ms with 100k approvals."""

    @pytest.mark.slow
    def test_lookup_by_identity_key_under_50ms_with_100k_rows(self, tmp_path) -> None:
        conn = _make_conn()
        harness = "codex"
        artifact_id = "codex:project:perf-tool"
        workspace = "ws-perf"
        launch_target = "run perf-tool"
        now = "2026-01-01T00:00:00Z"

        seed_pending_approval_rows(conn, 100_000, workspace=workspace)

        target = _make_request(
            harness=harness, artifact_id=artifact_id, workspace=workspace, launch_target=launch_target
        )
        add_approval_request(conn, target, now)
        identity_key = conn.execute(
            "select normalized_identity_key from approval_requests where request_id = ?", (target.request_id,)
        ).fetchone()[0]

        start = time.monotonic()
        result = conn.execute(
            """
            select request_id from approval_requests
            where harness = ?
              and artifact_id = ?
              and workspace IS ?
              and normalized_identity_key = ?
              and status = 'pending'
            order by created_at desc
            limit 1
            """,
            (harness, artifact_id, workspace, identity_key),
        ).fetchone()
        elapsed_ms = (time.monotonic() - start) * 1000

        assert result is not None, "Target row must be found by identity key"
        assert elapsed_ms < 50, f"Identity-key lookup took {elapsed_ms:.1f}ms, expected < 50ms"


class TestDuplicatePendingCollapsePerformance:
    """T742: duplicate pending collapse stays under 100 ms with 100k approvals."""

    @pytest.mark.slow
    def test_dedup_insert_under_100ms_with_100k_rows(self, tmp_path) -> None:
        conn = _make_conn()
        harness = "codex"
        artifact_id = "codex:project:dedup-tool"
        workspace = "ws-dedup"
        launch_target = "run dedup-tool --flag"
        now = "2026-01-01T00:00:00Z"

        seed_pending_approval_rows(conn, 99_999, workspace=workspace)

        first = _make_request(
            harness=harness,
            artifact_id=artifact_id,
            workspace=workspace,
            launch_target=launch_target,
        )
        first_id = add_approval_request(conn, first, now)

        repeat = _make_request(
            harness=harness, artifact_id=artifact_id, workspace=workspace, launch_target=launch_target
        )
        start = time.monotonic()
        second_id = add_approval_request(conn, repeat, now)
        elapsed_ms = (time.monotonic() - start) * 1000

        assert first_id == second_id, "Duplicate must be collapsed"
        assert elapsed_ms < 100, f"Dedup insert took {elapsed_ms:.1f}ms, expected < 100ms"


class TestApproveOnceNoSecondPrompt:
    """T745: approve a canary once → retry immediately → no second prompt unless command changes."""

    def test_approved_canary_policy_resolves_to_allow(self, tmp_path) -> None:
        """After approving a canary artifact, policy lookup must return 'allow' immediately."""
        from codex_plugin_scanner.guard.models import PolicyDecision
        from codex_plugin_scanner.guard.store import GuardStore

        guard_home = tmp_path / "guard-home"
        store = GuardStore(guard_home)
        artifact_id = "codex:project:canary-tool"
        artifact_hash_val = "hash-canary-v1"

        store.upsert_policy(
            PolicyDecision(
                harness="codex",
                scope="artifact",
                action="allow",
                artifact_id=artifact_id,
                artifact_hash=artifact_hash_val,
            ),
            "2026-01-01T00:00:00Z",
        )

        result = resolve_policy(store, "codex", artifact_id, artifact_hash_val, workspace=None)
        assert result == "allow", f"Canary must resolve to 'allow' immediately after approval, got {result!r}"

    def test_changed_artifact_hash_reprompts(self, tmp_path) -> None:
        """Canary with a different hash (changed command) must not inherit prior approval."""
        from codex_plugin_scanner.guard.models import PolicyDecision
        from codex_plugin_scanner.guard.store import GuardStore

        guard_home = tmp_path / "guard-home"
        store = GuardStore(guard_home)
        artifact_id = "codex:project:canary-tool"

        store.upsert_policy(
            PolicyDecision(
                harness="codex",
                scope="artifact",
                action="allow",
                artifact_id=artifact_id,
                artifact_hash="hash-canary-v1",
            ),
            "2026-01-01T00:00:00Z",
        )

        result = resolve_policy(store, "codex", artifact_id, "hash-canary-v2-changed", workspace=None)
        assert result is None, f"Changed hash must not inherit prior approval, got {result!r}"


class TestReceiptAnalyticsIndexes:
    def test_guard_store_creates_receipt_indexes(self, tmp_path) -> None:
        store = GuardStore(tmp_path / "guard-home")
        with store._connect() as connection:
            rows = connection.execute(
                """
                select name from sqlite_master
                where type = 'index' and tbl_name = 'runtime_receipts'
                """
            ).fetchall()
        names = {str(row["name"]) for row in rows}
        assert "idx_receipts_harness_artifact" not in names
        assert "idx_receipts_timestamp_harness" in names
        assert "idx_receipts_timestamp_desc" in names
        assert "idx_receipts_harness_timestamp_desc" in names
        assert "idx_receipts_harness_artifact_timestamp_desc" in names

    def test_hot_path_index_migration_adds_indexes_drops_redundant_and_refreshes_stats(self, tmp_path) -> None:
        guard_home = tmp_path / "guard-home"
        store = GuardStore(guard_home)
        # Simulate a pre-v35 database that still holds the 5 redundant indexes
        # and has not yet recorded migration 35.
        with store._connect() as connection:
            connection.execute(
                "create index if not exists idx_receipts_harness_artifact on runtime_receipts(harness, artifact_id)"
            )
            connection.execute(
                "create index if not exists idx_guard_review_outbox_request "
                "on guard_review_outbox_events (local_request_id, request_sequence)"
            )
            connection.execute("create index if not exists idx_evidence_request on guard_evidence(request_id)")
            connection.execute("create index if not exists idx_evidence_identity on guard_evidence(action_identity)")
            connection.execute(
                "create index if not exists idx_evidence_category_severity on guard_evidence(category, severity)"
            )
            connection.execute("delete from schema_migrations where version = 35")

        # Re-open GuardStore so migration 35 runs against the legacy layout.
        store = GuardStore(guard_home)
        with store._connect() as connection:
            all_indexes = {
                str(row["name"])
                for row in connection.execute("select name from sqlite_master where type = 'index'").fetchall()
            }
            for retired in (
                "idx_guard_review_outbox_request",
                "idx_receipts_harness_artifact",
                "idx_evidence_request",
                "idx_evidence_identity",
                "idx_evidence_category_severity",
            ):
                assert retired not in all_indexes
            for added in (
                "idx_policy_decisions_artifact_harness",
                "idx_policy_decisions_source",
                "idx_guard_review_outbox_request_sequences_binding",
            ):
                assert added in all_indexes

            artifact_plan = " ".join(
                str(row[3])
                for row in connection.execute(
                    "explain query plan select 1 from policy_decisions "
                    "where harness in ('claude', '*') and scope = 'artifact' limit 1"
                ).fetchall()
            )
            assert "idx_policy_decisions_artifact_harness" in artifact_plan

            source_plan = " ".join(
                str(row[3])
                for row in connection.execute(
                    "explain query plan select 1 from policy_decisions where source = 'policy-bundle' limit 1"
                ).fetchall()
            )
            assert "idx_policy_decisions_source" in source_plan

            seq_plan = " ".join(
                str(row[3])
                for row in connection.execute(
                    "explain query plan select 1 from guard_review_outbox_request_sequences "
                    "where oauth_source = 'default' and oauth_subject_hash = 's' "
                    "and workspace_id = 'w' and (machine_id is not 'm' or machine_installation_id is not 'i') limit 1"
                ).fetchall()
            )
            assert "idx_guard_review_outbox_request_sequences_binding" in seq_plan

    def test_outbox_approval_index_migration_upgrades_legacy_store(self, tmp_path) -> None:
        guard_home = tmp_path / "guard-home"
        store = GuardStore(guard_home)
        v36_indexes = (
            "idx_guard_review_outbox_unacked_ready",
            "idx_guard_review_outbox_ready_sequence",
            "idx_guard_review_outbox_quarantined_diag",
            "idx_approval_created",
            "idx_approval_last_seen",
        )
        # Simulate a pre-v36 database by dropping the v36 indexes and removing version 36.
        with store._connect() as connection:
            for name in v36_indexes:
                connection.execute(f"drop index if exists {name}")
            connection.execute("delete from schema_migrations where version = 36")

        # Re-open GuardStore so migration 36 upgrades the legacy database.
        store = GuardStore(guard_home)
        with store._connect() as connection:
            all_indexes = {
                str(row["name"])
                for row in connection.execute("select name from sqlite_master where type = 'index'").fetchall()
            }
            for added_v36 in v36_indexes:
                assert added_v36 in all_indexes
            applied = connection.execute("select 1 from schema_migrations where version = 36").fetchone()
            assert applied is not None

            outbox_status_plan = " ".join(
                str(row[3])
                for row in connection.execute(
                    "explain query plan select count(*), min(occurred_at), max(attempt_count), "
                    "max(last_error), min(next_attempt_at) from guard_review_outbox_events "
                    "where oauth_source = 'default' and binding_status = 'ready' and acknowledged_at is null"
                ).fetchall()
            )
            assert "COVERING INDEX idx_guard_review_outbox_unacked_ready" in outbox_status_plan

            for suffix in ("and stream_sequence < 42", ""):
                max_seq_plan = " ".join(
                    str(row[3])
                    for row in connection.execute(
                        "explain query plan select max(stream_sequence) from guard_review_outbox_events "
                        "where oauth_source = 'default' and oauth_subject_hash = 's' and workspace_id = 'w' "
                        f"and machine_id = 'm' and machine_installation_id = 'i' and binding_status = 'ready' {suffix}"
                    ).fetchall()
                )
                assert "COVERING INDEX idx_guard_review_outbox_ready_sequence" in max_seq_plan

            outbox_diag_plan = " ".join(
                str(row[3])
                for row in connection.execute(
                    "explain query plan select coalesce(count(*), 0) from guard_review_outbox_events "
                    "where binding_status = 'quarantined'"
                ).fetchall()
            )
            assert "COVERING INDEX idx_guard_review_outbox_quarantined_diag" in outbox_diag_plan

            created_plan = " ".join(
                str(row[3])
                for row in connection.execute(
                    "explain query plan select request_id from approval_requests order by created_at desc limit 50"
                ).fetchall()
            )
            assert "idx_approval_created" in created_plan
            assert "TEMP B-TREE" not in created_plan

            last_seen_plan = " ".join(
                str(row[3])
                for row in connection.execute(
                    "explain query plan select request_id from approval_requests "
                    "order by last_seen_at desc, request_id desc limit 50"
                ).fetchall()
            )
            assert "idx_approval_last_seen" in last_seen_plan
            assert "TEMP B-TREE" not in last_seen_plan

    def test_guard_store_creates_receipt_rollup_tables(self, tmp_path) -> None:
        store = GuardStore(tmp_path / "guard-home")
        with store._connect() as connection:
            rows = connection.execute(
                """
                select name from sqlite_master
                where type = 'table'
                  and name in (
                    'receipt_aggregate_totals',
                    'receipt_daily_rollups',
                    'receipt_harness_rollups',
                    'receipt_artifact_rollups'
                  )
                """
            ).fetchall()
        names = {str(row["name"]) for row in rows}
        assert "receipt_aggregate_totals" in names
        assert "receipt_daily_rollups" in names
        assert "receipt_harness_rollups" in names
        assert "receipt_artifact_rollups" in names
