"""Tests for acknowledged outbox pruning and stale pending approval expiration."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from codex_plugin_scanner.guard.store import GuardStore


def test_storage_maintenance_prunes_acked_outbox_and_expires_stale_pending_approvals(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    now = datetime(2026, 7, 25, tzinfo=timezone.utc)
    stale = (now - timedelta(days=20)).isoformat()
    fresh = (now - timedelta(hours=1)).isoformat()
    with store._connect() as connection:  # pyright: ignore[reportPrivateUsage]
        connection.execute(
            """
            insert into guard_review_outbox_events (
                oauth_source, oauth_subject_hash, workspace_id, machine_id,
                machine_installation_id, local_request_id, request_sequence,
                event_id, event_type, event_schema_version, payload_json,
                payload_hash, occurred_at, binding_status, attempt_count,
                next_attempt_at, acknowledged_at
            ) values
                (
                    'local', 'subj', 'ws', 'm', 'i', 'req-1', 1, 'ev-acked',
                    'approval_created', 1, '{}', 'h1', ?, 'ready', 1, ?, ?
                ),
                (
                    'local', 'subj', 'ws', 'm', 'i', 'req-2', 1, 'ev-pending',
                    'approval_created', 1, '{}', 'h2', ?, 'ready', 1, ?, null
                )
            """,
            (stale, stale, stale, stale, stale),
        )
        connection.execute(
            """
            insert into approval_requests (
                request_id, harness, artifact_id, artifact_name, artifact_type,
                artifact_hash, policy_action, recommended_scope, changed_fields_json,
                source_scope, config_path, review_command, approval_url, status,
                created_at, last_seen_at
            ) values
                (
                    'req-stale', 'claude-code', 'a1', 'tool', 'command', 'h1',
                    'review', 'once', '[]', 'workspace', '/tmp/c', 'cmd',
                    'http://127.0.0.1:1/r1', 'pending', ?, ?
                ),
                (
                    'req-fresh', 'claude-code', 'a2', 'tool', 'command', 'h2',
                    'review', 'once', '[]', 'workspace', '/tmp/c', 'cmd',
                    'http://127.0.0.1:1/r2', 'pending', ?, ?
                )
            """,
            (stale, stale, fresh, fresh),
        )
        connection.commit()

    result = store.maintain_storage(now=now, detail_retain_days=30, batch_size=50)

    assert result.acked_outbox_deleted == 1
    assert result.stale_approvals_expired == 1
    with store._connect() as connection:  # pyright: ignore[reportPrivateUsage]
        outbox_ids = [
            row[0] for row in connection.execute("select event_id from guard_review_outbox_events order by event_id")
        ]
        statuses = dict(connection.execute("select request_id, status from approval_requests").fetchall())
    assert "ev-acked" not in outbox_ids
    assert "ev-pending" in outbox_ids
    assert statuses == {"req-stale": "expired", "req-fresh": "pending"}
