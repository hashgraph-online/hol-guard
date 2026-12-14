"""Synthetic heavy SQLite fixture generator for the Repair-Storm Emulator.

Creates a realistic multi-table Guard store (command_activity,
native_hook_decision_receipts, acknowledged guard_review_outbox_events, and
aged pending approval_requests) using only synthetic identifiers so CI and
local soak runs can reproduce storage-bloat and contention conditions safely.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from codex_plugin_scanner.guard.store import GuardStore


@dataclass(frozen=True, slots=True)
class ProfileConfig:
    """Row counts and payload sizes for one emulation profile."""

    name: str
    command_activity_rows: int
    native_receipt_rows: int
    acked_outbox_rows: int
    outbox_payload_bytes: int
    aged_pending_approvals: int
    age_days: int


_PROFILES: dict[str, ProfileConfig] = {
    "ci": ProfileConfig(
        name="ci",
        command_activity_rows=3_000,
        native_receipt_rows=1_500,
        acked_outbox_rows=300,
        outbox_payload_bytes=2_048,
        aged_pending_approvals=250,
        age_days=105,
    ),
    "soak": ProfileConfig(
        name="soak",
        command_activity_rows=120_000,
        native_receipt_rows=60_000,
        acked_outbox_rows=6_000,
        outbox_payload_bytes=8_192,
        aged_pending_approvals=4_000,
        age_days=105,
    ),
}


@dataclass(frozen=True, slots=True)
class FixtureStats:
    """Summary of the generated bloated Guard store."""

    guard_home: Path
    db_path: Path
    db_bytes: int
    wal_bytes: int
    command_activity_rows: int
    native_receipt_rows: int
    acked_outbox_rows: int
    aged_pending_approvals: int


def profile_config(name: str) -> ProfileConfig:
    if name not in _PROFILES:
        valid = ", ".join(sorted(_PROFILES))
        raise ValueError(f"Unknown emulator profile {name!r}; expected one of: {valid}")
    return _PROFILES[name]


def _iso_days_ago(now: datetime, days: int, offset_seconds: int) -> str:
    return (now - timedelta(days=days) + timedelta(seconds=offset_seconds)).isoformat()


def _seed_command_activity(
    conn: sqlite3.Connection,
    *,
    count: int,
    now: datetime,
    age_days: int,
) -> None:
    rows = []
    for index in range(count):
        day_offset = (index * age_days) // max(count, 1)
        ts = _iso_days_ago(now, age_days - day_offset, index % 3600)
        activity_id = f"act-synth-{index:08d}"
        rows.append(
            (
                activity_id,
                ts,
                "claude-code" if index % 2 == 0 else "devin",
                "pre",
                "allowed_unconfirmed",
                "pre_hook",
                "allow",
                "policy",
                None,
                None,
                None,
                0,
                0,
                "not-applicable",
                "not_applicable",
                None,
                "not_measured",
                "not_measured",
                "1.0.0",
            )
        )
    conn.executemany(
        """
        insert into command_activity (
            activity_id, occurred_at, harness, hook_phase, execution_status,
            proof_level, policy_action, decision_reason_code, controlling_rule_id,
            parse_confidence, uncertainty_class, match_count, prompted,
            approval_reuse_status, receipt_link_status, receipt_id,
            evaluation_latency_bucket, persistence_latency_bucket, schema_version
        ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )


def _seed_native_receipts(
    conn: sqlite3.Connection,
    *,
    count: int,
    now: datetime,
    age_days: int,
) -> int:
    digest = "a" * 64
    rows = []
    for index in range(count):
        ts = _iso_days_ago(now, age_days - (index % max(age_days, 1)), index)
        decision_id = f"dec-synth-{index:08d}"
        req_digest = hashlib.sha256(decision_id.encode("utf-8")).hexdigest()
        rows.append(
            (
                decision_id,
                "guard-native-hook-decision-receipt.v1",
                1,
                "rust",
                f"req-rcpt-{index:08d}",
                req_digest,
                "devin" if index % 3 == 0 else "claude-code",
                "PreToolUse",
                "shell",
                1000 + index,
                digest,
                "allow",
                "allow",
                "allow",
                "native_policy_allow",
                1,
                0,
                0,
                1000,
                ts,
            )
        )
    conn.executemany(
        """
        insert into native_hook_decision_receipts (
            decision_id, schema, version, authority, request_id, request_digest,
            harness, event_name, payload_kind, policy_generation, policy_digest,
            decision, model_output_action, policy_action, reason_code,
            workspace_bound, source_ref_external_allowed, observe_mode,
            deadline_budget_ms, recorded_at
        ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    return int(conn.execute("select count(*) from native_hook_decision_receipts").fetchone()[0])


def _seed_acked_outbox(
    conn: sqlite3.Connection,
    *,
    count: int,
    payload_bytes: int,
    now: datetime,
    age_days: int,
) -> None:
    padding = "x" * max(payload_bytes - 128, 64)
    rows = []
    for index in range(count):
        ts = _iso_days_ago(now, max(age_days - (index % 30), 10), index)
        payload = json.dumps({"synthetic": True, "seq": index, "pad": padding}, separators=(",", ":"))
        payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        rows.append(
            (
                "local-oauth",
                "subj-" + ("0" * 59),
                "ws-synthetic",
                "machine-synthetic",
                "install-synthetic",
                f"req-outbox-{index:08d}",
                1,
                f"ev-outbox-{index:08d}",
                "approval_created",
                1,
                payload,
                payload_hash,
                ts,
                "ready",
                None,
                1,
                ts,
                None,
                ts,
            )
        )
    conn.executemany(
        """
        insert into guard_review_outbox_events (
            oauth_source, oauth_subject_hash, workspace_id, machine_id,
            machine_installation_id, local_request_id, request_sequence, event_id, event_type,
            event_schema_version, payload_json, payload_hash, occurred_at, binding_status,
            quarantine_reason, attempt_count, next_attempt_at, last_error,
            acknowledged_at
        ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )


def _seed_aged_pending_approvals(
    conn: sqlite3.Connection,
    *,
    count: int,
    now: datetime,
    age_days: int,
) -> None:
    rows = []
    for index in range(count):
        ts = _iso_days_ago(now, max(age_days - (index % 45), 5), index)
        req_id = f"req-pending-{index:08d}"
        rows.append(
            (
                req_id,
                "claude-code",
                f"artifact-synth-{index:08d}",
                f"synthetic-tool-{index % 20}",
                "command",
                hashlib.sha256(req_id.encode("utf-8")).hexdigest(),
                "example-org",
                "review",
                "once",
                "[]",
                "workspace",
                "local",
                "/tmp/example-workspace/config.json",
                "/tmp/example-workspace",
                "echo synthetic",
                f"id-key-{index:08d}",
                f"action-id-{index:08d}",
                f"group-{index % 10}",
                1,
                ts,
                "hook",
                "Synthetic review item",
                "[]",
                "Synthetic Tool",
                "Workspace",
                "Synthetic trigger",
                "Synthetic why now",
                "echo synthetic",
                "Synthetic headline",
                "{}",
                "{}",
                "hol-guard approvals list",
                "{}",
                "{}",
                None,
                "echo synthetic",
                None,
                "3.63.0a35",
                "3.63.0a35",
                "3.63.0a35",
                0,
                "hol-guard approvals approve",
                f"http://127.0.0.1:5475/requests/{req_id}",
                "pending",
                None,
                None,
                "synthetic pending review",
                ts,
                None,
                None,
            )
        )
    conn.executemany(
        """
        insert into approval_requests (
            request_id, harness, artifact_id, artifact_name, artifact_type,
            artifact_hash, publisher, policy_action, recommended_scope,
            changed_fields_json, source_scope, oauth_source, config_path,
            workspace, launch_target, normalized_identity_key, action_identity,
            queue_group_id, dedupe_count, last_seen_at, transport, risk_summary,
            risk_signals_json, artifact_label, source_label, trigger_summary,
            why_now, launch_summary, risk_headline, action_envelope_json,
            decision_v2_json, fallback_cli_command, scanner_evidence_json,
            browser_intent_json, desktop_notified_at, raw_command_text,
            continuation_snapshot_json, guard_version, first_seen_guard_version,
            last_seen_guard_version, watch_only_observation, review_command,
            approval_url, status, resolution_action, resolution_scope, reason,
            created_at, resolved_at, extension_allow_hint_json
        ) values (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        """,
        rows,
    )


def build_bloated_store(guard_home: Path, *, profile: str = "ci") -> FixtureStats:
    """Initialize a real GuardStore and populate scaled bloat tables."""

    cfg = profile_config(profile)
    guard_home.mkdir(parents=True, exist_ok=True)
    GuardStore(guard_home)
    now = datetime.now(timezone.utc)
    db_path = guard_home / "guard.db"

    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("pragma journal_mode = wal")
        _seed_command_activity(conn, count=cfg.command_activity_rows, now=now, age_days=cfg.age_days)
        inserted_receipts = _seed_native_receipts(conn, count=cfg.native_receipt_rows, now=now, age_days=cfg.age_days)
        _seed_acked_outbox(
            conn,
            count=cfg.acked_outbox_rows,
            payload_bytes=cfg.outbox_payload_bytes,
            now=now,
            age_days=cfg.age_days,
        )
        _seed_aged_pending_approvals(
            conn,
            count=cfg.aged_pending_approvals,
            now=now,
            age_days=cfg.age_days,
        )
        conn.commit()

    wal_path = guard_home / "guard.db-wal"
    return FixtureStats(
        guard_home=guard_home,
        db_path=db_path,
        db_bytes=db_path.stat().st_size if db_path.exists() else 0,
        wal_bytes=wal_path.stat().st_size if wal_path.exists() else 0,
        command_activity_rows=cfg.command_activity_rows,
        native_receipt_rows=inserted_receipts,
        acked_outbox_rows=cfg.acked_outbox_rows,
        aged_pending_approvals=cfg.aged_pending_approvals,
    )
