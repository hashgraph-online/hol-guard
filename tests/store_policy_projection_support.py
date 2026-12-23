"""Real SQLite host fixtures for native policy projection lifecycle tests."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from codex_plugin_scanner.guard import native_guard_store as transport
from codex_plugin_scanner.guard import store_policy_projection as projection
from codex_plugin_scanner.guard.policy_integrity import is_remote_policy_source
from codex_plugin_scanner.guard.store_policy_integrity_runtime import StorePolicyIntegrityAdminMixin
from codex_plugin_scanner.guard.store_secret_policy_integrity import StoreSecretPolicyIntegrityMixin

_STATE = {"mode": "protected", "enforcement": "enforce", "generation": 3, "key_id": "synthetic-key"}
_KEY = b"x" * 32
_SELECTION = {"selection": "list", "harness": None}


class Host(StorePolicyIntegrityAdminMixin):
    """Real SQL rows; mocked integrity and resident transport, no keyring."""

    guard_home = Path("/synthetic/guard-home")

    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            create table policy_decisions (
                decision_id integer primary key, harness text, scope text, artifact_id text,
                artifact_hash text, workspace text, publisher text, action text, reason text,
                owner text, source text, expires_at text, updated_at text,
                policy_document_schema_version text, policy_document_id text, policy_document_digest text,
                policy_rule_id text, policy_provenance_json text, integrity_version integer,
                integrity_generation integer, payload_hash text, payload_mac text,
                integrity_key_id text, signed_at text
            );
            create table sync_state (state_key text primary key, payload_json text);
            create table runtime_receipts (receipt_id text, artifact_name text, capabilities_summary text,
                provenance_summary text, source_scope text, scanner_evidence_json text, artifact_id text,
                harness text, artifact_hash text, timestamp text, approval_request_id text);
            create table artifact_inventory (artifact_name text, launch_command text, source_scope text,
                harness text, artifact_id text);
            create table approval_requests (trigger_summary text, launch_target text, artifact_name text,
                launch_summary text, workspace text, request_id text, resolved_at text, resolution_scope text,
                resolution_action text, harness text, artifact_id text, artifact_hash text);
            insert into policy_decisions(
                decision_id,harness,scope,artifact_id,action,source,updated_at,policy_document_id)
                values (1,'codex','artifact','local','allow','local','2026-12-20','document'),
                       (2,'claude-code','artifact','remote','allow','cloud-sync','2026-12-21','cloud-document');
            insert into policy_decisions(decision_id,harness,scope,artifact_id,action,source,updated_at,expires_at)
                values (3,'codex','artifact','hidden','allow','approval-gate','2026-12-22','2099-01-01');
        """)
        self.calls: list[Any] = []
        self.locked = False
        self.open = False
        self.fail_method: str | None = None
        self.bad_digest = False
        self.bad_row = False
        self.plan_override: object | None = None
        self.drop_local_after_refresh = False
        self.expected_state = dict(_STATE)

    @contextmanager
    def hold_policy_integrity_generation_lock(self, *, timeout_seconds: float = 0) -> Iterator[None]:
        assert not self.open and not self.locked and timeout_seconds == 0
        self.calls.append("lock")
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        assert not self.open
        self.open = True
        with self.db:
            try:
                yield self.db
            finally:
                self.open = False

    def _refresh_policy_integrity_state(
        self, connection: sqlite3.Connection, *, now: str, create_key: bool, generation_lock_held: bool = False
    ) -> dict[str, object]:
        assert self.open and generation_lock_held == self.locked
        self.calls.append(("refresh", create_key, generation_lock_held))
        connection.execute("insert or replace into sync_state values ('policy_integrity',?)", (json.dumps(_STATE),))
        if self.drop_local_after_refresh:
            connection.execute("delete from policy_decisions where decision_id=1")
        return dict(_STATE)

    def _policy_integrity_secret_material(self, *, create: bool) -> tuple[bytes, str]:
        self.calls.append(("key", create))
        return _KEY, "synthetic-key"

    def _policy_integrity_results_for_rows(self, rows, *, mode, **_kwargs):
        if mode == "degraded":
            return [
                SimpleNamespace(status="degraded_mode", message="policy_integrity_backend_unavailable") for _ in rows
            ]
        return [SimpleNamespace(status="missing_integrity", message="policy_integrity_metadata_missing") for _ in rows]

    def _policy_integrity_result_for_row(self, row, **kwargs):
        return self._policy_integrity_results_for_rows([row], **kwargs)[0]

    def _attach_policy_source_contexts(self, items) -> None:
        self.calls.append(("legacy_context", len(items)))

    def _snapshot(self, args: Mapping[str, object]) -> tuple[str, bool, list[sqlite3.Row]]:
        sql = "select * from policy_decisions where not (source='approval-gate' and expires_at is not null)"
        params: tuple[object, ...] = ()
        if args["selection"] == "get":
            sql += " and decision_id=?"
            params = (args["decision_id"],)
        elif args.get("harness") is not None:
            sql += " and harness=?"
            params = (args["harness"],)
        rows = list(self.db.execute(sql + " order by updated_at desc", params))
        needs = args["selection"] == "get" or any(not is_remote_policy_source(row["source"]) for row in rows)
        marker = self.db.execute("select payload_json from sync_state where state_key='policy_integrity'").fetchone()
        digest = hashlib.sha256(
            json.dumps([dict(row) for row in rows] + [marker[0] if marker and needs else None]).encode()
        ).hexdigest()
        return f"sha256:{digest}", needs, rows

    def _native_store_call(self, method: str, args: Mapping[str, object]):
        assert self.locked and not self.open  # refresh transaction must have committed
        self.calls.append((method, dict(args)))
        if method == self.fail_method:
            raise transport._unavailable("native_guard_store_policy_projection_stale")
        digest, needs, rows = self._snapshot(args)
        if method == projection._PLAN:
            if self.plan_override is not None:
                return self.plan_override
            return {"snapshot_sha256": digest, "needs_integrity": needs}
        assert method == projection._PROJECT
        assert args["snapshot_sha256"] == digest
        assert ("integrity_state" in args) == needs
        if needs:
            assert args["integrity_state"] == self.expected_state
            marker = self.db.execute(
                "select payload_json from sync_state where state_key='policy_integrity'"
            ).fetchone()
            assert marker is not None and json.loads(marker[0]) == self.expected_state
            assert args["integrity_key_b64"] == projection.encode_key(_KEY)
            assert args["integrity_key_id"] == "synthetic-key"
        projected = []
        for row in rows:
            item = self._policy_decision_dict_from_row(row)
            if args["selection"] == "get":
                for field in projection._DOCUMENT:
                    item.pop(field, None)
            if not is_remote_policy_source(row["source"]):
                item.update(
                    integrity_status="missing_integrity",
                    integrity_message="policy_integrity_metadata_missing",
                    integrity_mode="protected",
                    integrity_enforcement="enforce",
                )
            projected.append(item)
        if self.bad_row and projected:
            projected[0]["payload_mac"] = "must-never-appear"
        return {
            "snapshot_sha256": "sha256:" + "0" * 64 if self.bad_digest else digest,
            "rows": projected,
            "contexts_available": False,
        }


class PendingGenerationHost(Host):
    """Exercise the actual Python refresh and pending-generation recovery code."""

    _load_policy_integrity_state = staticmethod(StoreSecretPolicyIntegrityMixin._load_policy_integrity_state)
    _store_policy_integrity_state = staticmethod(StoreSecretPolicyIntegrityMixin._store_policy_integrity_state)
    _count_legacy_local_policy_rows = staticmethod(StoreSecretPolicyIntegrityMixin._count_legacy_local_policy_rows)

    def __init__(self, busy_error: type[OSError] | None) -> None:
        super().__init__()
        self.busy_error = busy_error
        self.db.execute("alter table sync_state add column updated_at text")
        self.db.commit()
        self._policy_integrity_secret_store = object()
        self.trusted = {"version": 1, "generation": 3, "pending_generation": 4, "cutover_complete": True}

    @contextmanager
    def hold_policy_integrity_generation_lock(self, *, timeout_seconds: float = 0) -> Iterator[None]:
        assert timeout_seconds == 0
        if self.busy_error is not None:
            self.calls.append(("lock_busy", self.open))
            raise self.busy_error("generation busy")
        with super().hold_policy_integrity_generation_lock(timeout_seconds=timeout_seconds):
            yield

    def _policy_integrity_path_warnings(self) -> list[str]:
        return []

    def _load_policy_integrity_control_state(self, *, create: bool) -> dict[str, object]:
        return dict(self.trusted)

    def _read_policy_integrity_control_state_uncached(self) -> dict[str, object]:
        assert self.locked
        return dict(self.trusted)

    def _store_policy_integrity_control_state(self, state: Mapping[str, object]) -> bool:
        self.trusted = dict(state)
        return True

    @staticmethod
    def _policy_integrity_secret_store_is_unavailable(_backend: object) -> bool:
        return False

    def _policy_integrity_backend_name(self) -> str:
        return "synthetic"

    def _queue_policy_integrity_state_notification(self, connection, payload) -> None:
        self.calls.append(("notification", payload["mode"]))

    def _refresh_policy_integrity_state(
        self, connection: sqlite3.Connection, *, now: str, create_key: bool, generation_lock_held: bool = False
    ) -> dict[str, object]:
        assert self.open and generation_lock_held == self.locked
        self.calls.append(("refresh", create_key, generation_lock_held))
        state = StoreSecretPolicyIntegrityMixin._refresh_policy_integrity_state(
            self, connection, now=now, create_key=create_key, generation_lock_held=generation_lock_held
        )
        self.expected_state = state
        return state
