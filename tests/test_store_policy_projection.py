"""Host lifecycle parity and refusal tests; native SQL proof is separate."""

from __future__ import annotations

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from codex_plugin_scanner.guard import native_guard_store as transport
from codex_plugin_scanner.guard import store_policy_integrity_recovery as recovery
from codex_plugin_scanner.guard import store_policy_projection as projection
from tests.store_policy_projection_support import _KEY, _SELECTION, _STATE, Host, PendingGenerationHost


class ProjectionHostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.host = Host()
        self.addCleanup(self.host.db.close)

    def test_local_list_refresh_replans_and_matches_actual_legacy_sql(self) -> None:
        with patch.object(projection, "projection_available", return_value=False):
            expected = self.host.list_policy_decisions()
        self.host.db.execute("delete from sync_state")
        self.host.db.commit()
        self.host.calls.clear()
        with patch.object(projection, "projection_available", return_value=True):
            actual = self.host.list_policy_decisions()
        self.assertEqual(actual, expected)
        calls = self.host.calls
        self.assertEqual(calls[0], "lock")
        self.assertEqual(calls[1][0], projection._PLAN)
        self.assertEqual(calls[2:4], [("refresh", True, True), ("key", True)])
        self.assertEqual(calls[4][0], projection._PLAN)
        self.assertEqual(calls[5][0], projection._PROJECT)
        self.assertFalse(self.host.locked)
        self.assertEqual(len(calls), 6)

    def test_get_hidden_absent_and_remote_only_keep_original_create_flags(self) -> None:
        with patch.object(projection, "projection_available", return_value=True):
            self.assertIsNone(self.host.get_policy_decision(3))
            self.assertEqual(self.host.calls[2:4], [("refresh", False, True), ("key", False)])
            self.host.calls.clear()
            self.assertIsNone(self.host.get_policy_decision(999))
            self.assertEqual(self.host.calls[2:4], [("refresh", False, True), ("key", False)])
            self.host.calls.clear()
            remote = self.host.list_policy_decisions("claude-code")
        self.assertEqual([item["decision_id"] for item in remote], [2])
        self.assertEqual(len(self.host.calls), 3)
        self.assertNotIn("integrity_state", self.host.calls[-1][1])
        self.assertNotIn("integrity_key_b64", self.host.calls[-1][1])
        self.assertNotIn("integrity_status", remote[0])

    def test_get_matches_legacy_and_omits_document_provenance(self) -> None:
        with patch.object(projection, "projection_available", return_value=False):
            expected = self.host.get_policy_decision(1)
        self.host.calls.clear()
        with patch.object(projection, "projection_available", return_value=True):
            actual = self.host.get_policy_decision(1)
        self.assertEqual(actual, expected)
        self.assertNotIn("policy_document_id", actual)
        self.assertEqual(self.host.calls[2:4], [("refresh", False, True), ("key", False)])

    def test_remote_after_refresh_does_not_ship_keys(self) -> None:
        self.host.drop_local_after_refresh = True
        with patch.object(projection, "projection_available", return_value=True):
            rows = self.host.list_policy_decisions()
        self.assertEqual([row["decision_id"] for row in rows], [2])
        self.assertNotIn("integrity_state", self.host.calls[-1][1])
        self.assertNotIn("integrity_key_b64", self.host.calls[-1][1])

    def test_failures_after_dispatch_never_select_legacy_sql(self) -> None:
        for method in [projection._PLAN, projection._PROJECT]:
            self.host.calls.clear()
            self.host.fail_method = method
            with (
                patch.object(projection, "projection_available", return_value=True),
                self.assertRaises(transport.NativeGuardStoreUnavailable),
            ):
                self.host.list_policy_decisions()
            self.assertFalse(any(isinstance(call, tuple) and call[0] == "legacy_context" for call in self.host.calls))
            self.assertFalse(self.host.locked)

    def test_malformed_plan_or_project_payload_fails_closed(self) -> None:
        with patch.object(projection, "projection_available", return_value=True):
            self.host.plan_override = {"snapshot_sha256": "bad", "needs_integrity": True}
            with self.assertRaises(transport.NativeGuardStoreUnavailable):
                self.host.list_policy_decisions()
            self.host.plan_override = None
            self.host.bad_digest = True
            with self.assertRaises(transport.NativeGuardStoreUnavailable):
                self.host.list_policy_decisions()
            self.host.bad_digest = False
            self.host.bad_row = True
            with self.assertRaises(transport.NativeGuardStoreUnavailable):
                self.host.list_policy_decisions()

    def test_capability_or_nonprovisioned_home_is_determined_before_rpc(self) -> None:
        status = SimpleNamespace(
            available=True,
            compatible=True,
            identity=object(),
            capabilities=SimpleNamespace(features=("guard-store-v1", "resident-protocol-v2")),
        )
        with (
            patch.object(projection, "native_runtime_status", return_value=status),
            patch.object(projection, "ensure_resident_prerequisite", return_value=False) as prerequisite,
        ):
            self.assertFalse(projection.projection_available(self.host))
            prerequisite.assert_not_called()
            status.capabilities.features += (transport.POLICY_PROJECTION_FEATURE,)
            self.assertFalse(projection.projection_available(self.host))
            prerequisite.assert_called_once_with(self.host.guard_home, store=self.host, provision=False)
        self.assertEqual(self.host.calls, [])

    def test_projection_transport_must_not_provision_a_signing_key(self) -> None:
        with (
            patch.object(transport, "ensure_resident_prerequisite", return_value=False) as prerequisite,
            patch.object(transport, "_resident_request") as resident,
        ):
            with self.assertRaises(transport.NativeGuardStoreUnavailable):
                transport.native_guard_store_call(
                    store_path=self.host.guard_home / "guard.db",
                    guard_home=self.host.guard_home,
                    source="guard",
                    method=projection._PLAN,
                    args=_SELECTION,
                    deadline_monotonic=1e20,
                )
            prerequisite.assert_called_once_with(self.host.guard_home, store=None, provision=False)
            resident.assert_not_called()

    def test_inconsistent_refresh_evidence_and_unbound_native_response_are_errors(self) -> None:
        with (
            patch.object(projection, "projection_available", return_value=True),
            patch.object(self.host, "_policy_integrity_secret_material", return_value=(_KEY, "wrong-key")),
            self.assertRaises(transport.NativeGuardStoreUnavailable) as raised,
        ):
            self.host.list_policy_decisions()
        self.assertEqual(raised.exception.reason, "native_guard_store_policy_projection_stale")
        self.assertFalse(self.host.locked)
        self.assertFalse(any(isinstance(call, tuple) and call[0] == projection._PROJECT for call in self.host.calls))

        status = SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(sha256="0" * 64),
            capabilities=SimpleNamespace(
                features=("guard-store-v1", "resident-protocol-v2", transport.POLICY_PROJECTION_FEATURE)
            ),
        )
        with (
            patch.object(transport, "ensure_resident_prerequisite", return_value=True),
            patch.object(transport, "native_runtime_status", return_value=status),
            patch.object(transport, "native_record_resident_failure"),
            patch.object(
                transport, "_resident_request", return_value={"request_sha256": "sha256:" + "0" * 64}
            ) as resident,
        ):
            with self.assertRaises(transport.NativeGuardStoreUnavailable):
                transport.native_guard_store_call(
                    store_path=self.host.guard_home / "guard.db",
                    guard_home=self.host.guard_home,
                    source="guard",
                    method=projection._PROJECT,
                    args=_SELECTION,
                    deadline_monotonic=1e20,
                )
            self.assertEqual(resident.call_args.kwargs["required_feature"], transport.POLICY_PROJECTION_FEATURE)

    def test_preexisting_connection_scope_and_cold_home_select_legacy_before_dispatch(self) -> None:
        status = SimpleNamespace(
            available=True,
            compatible=True,
            identity=object(),
            capabilities=SimpleNamespace(
                features=("guard-store-v1", "resident-protocol-v2", transport.POLICY_PROJECTION_FEATURE)
            ),
        )
        with (
            patch.object(projection, "native_runtime_status", return_value=status),
            patch.object(projection, "ensure_resident_prerequisite", return_value=False) as prerequisite,
        ):
            remote = self.host.list_policy_decisions("claude-code")
            self.assertEqual([item["decision_id"] for item in remote], [2])
            self.assertEqual(self.host.calls, [("legacy_context", 1)])
            prerequisite.assert_called_once_with(self.host.guard_home, store=self.host, provision=False)
        self.host.calls.clear()
        with (
            patch.object(projection.store_connection_scope, "owns_scope", return_value=True),
            patch.object(projection, "native_runtime_status") as runtime,
        ):
            self.assertIsNone(self.host.get_policy_decision(999))
            runtime.assert_not_called()
        self.assertEqual(self.host.calls, [("refresh", False, False), ("key", False)])

    def test_malformed_refreshed_state_stops_before_replan_or_projection(self) -> None:
        with (
            patch.object(projection, "projection_available", return_value=True),
            patch.object(self.host, "_refresh_policy_integrity_state", return_value={**_STATE, "generation": True}),
            self.assertRaises(transport.NativeGuardStoreUnavailable) as raised,
        ):
            self.host.list_policy_decisions()
        self.assertEqual(raised.exception.reason, "native_guard_store_policy_projection_invalid")
        native_methods = [call[0] for call in self.host.calls if isinstance(call, tuple)]
        self.assertEqual(native_methods, [projection._PLAN, "key"])
        self.assertFalse(self.host.locked)

    def test_busy_generation_preflight_preserves_real_deferred_diagnostics(self) -> None:
        # Existing marker and absent marker, both read operations, both
        # lock-acquisition exception families. Reconciliation must not write
        # a new generation marker while a different writer owns the lock.
        for error in (OSError, TimeoutError):
            for initial in (None, '{"mode":"protected","generation":3}'):
                for is_get in (False, True):
                    with self.subTest(error=error.__name__, initial=initial, is_get=is_get):
                        host = PendingGenerationHost(error)
                        try:
                            if initial is not None:
                                host.db.execute(
                                    "insert into sync_state(state_key,payload_json) values ('policy_integrity',?)",
                                    (initial,),
                                )
                                host.db.commit()
                            with (
                                patch.object(projection, "projection_available", return_value=True),
                                patch.object(recovery, "native_reconcile_policy_integrity_generation") as reconcile,
                            ):
                                if is_get:
                                    row = host.get_policy_decision(1)
                                else:
                                    row = next(
                                        item for item in host.list_policy_decisions() if item["decision_id"] == 1
                                    )
                                reconcile.assert_not_called()
                            self.assertEqual(row["integrity_mode"], "degraded")
                            self.assertEqual(row["integrity_status"], "degraded_mode")
                            self.assertEqual(row["integrity_message"], "policy_integrity_backend_unavailable")
                            self.assertEqual(host.expected_state["generation"], 3)
                            self.assertEqual(host.calls.count(("refresh", not is_get, False)), 1)
                            self.assertEqual(
                                [call for call in host.calls if isinstance(call, tuple) and call[0] == "lock_busy"],
                                [("lock_busy", False), ("lock_busy", True)],
                            )
                            self.assertFalse(
                                any(
                                    isinstance(call, tuple) and call[0] in {projection._PLAN, projection._PROJECT}
                                    for call in host.calls
                                )
                            )
                            self.assertFalse(
                                any(isinstance(call, tuple) and call[0] == "notification" for call in host.calls)
                            )
                            stored = host.db.execute("select payload_json from sync_state").fetchone()
                            self.assertEqual(stored[0] if stored else None, initial)
                        finally:
                            host.db.close()

    def test_held_generation_lock_persists_previously_absent_marker_before_replan(self) -> None:
        host = PendingGenerationHost(None)
        self.addCleanup(host.db.close)
        self.assertIsNone(host.db.execute("select payload_json from sync_state").fetchone())
        next_state = {**host.trusted, "generation": 4, "pending_generation": None}
        with (
            patch.object(projection, "projection_available", return_value=True),
            patch.object(
                recovery, "native_reconcile_policy_integrity_generation", return_value=next_state
            ) as reconcile,
            patch.object(
                recovery.store_connection_scope, "owns_scope", side_effect=AssertionError("inverted lock order")
            ),
        ):
            row = host.get_policy_decision(1)
        reconcile.assert_called_once()
        self.assertEqual(row["integrity_mode"], "protected")
        self.assertEqual(host.expected_state["generation"], 4)
        self.assertEqual(host.calls.count("lock"), 1)
        self.assertEqual(host.calls.count(("refresh", False, True)), 1)
        self.assertEqual(
            [
                call[0]
                for call in host.calls
                if isinstance(call, tuple) and call[0] in {projection._PLAN, projection._PROJECT}
            ],
            [projection._PLAN, projection._PLAN, projection._PROJECT],
        )
        self.assertEqual(
            json.loads(host.db.execute("select payload_json from sync_state").fetchone()[0]), host.expected_state
        )
        self.assertFalse(host.locked)

    def test_oserror_after_lock_acquisition_is_not_compatibility_selection(self) -> None:
        with (
            patch.object(projection, "projection_available", return_value=True),
            patch.object(self.host, "_native_store_call", side_effect=OSError("resident failure")),
            self.assertRaises(OSError),
        ):
            self.host.list_policy_decisions()
        self.assertEqual(self.host.calls, ["lock"])
        self.assertFalse(self.host.locked)

    def test_large_and_noncanonical_rows_select_legacy_before_any_native_plan(self) -> None:
        oversized = "x" * (2 * 1024 * 1024)
        self.host.db.execute("update policy_decisions set reason=? where decision_id=1", (oversized,))
        self.host.db.commit()
        with patch.object(projection, "projection_available", return_value=True):
            decision = self.host.get_policy_decision(1)
        self.assertEqual(decision["reason"], oversized)
        self.assertEqual(self.host.calls, ["lock", ("refresh", False, False), ("key", False), ("legacy_context", 1)])
        self.host.calls.clear()
        # SQLite INTEGER affinity permits REAL values. The old projector
        # converts the value with int(); the new lane must not reject a
        # formerly visible row or silently change its representation.
        self.host.db.execute("update policy_decisions set reason=null, integrity_version=1.5 where decision_id=1")
        self.host.db.commit()
        with patch.object(projection, "projection_available", return_value=True):
            decision = self.host.get_policy_decision(1)
        self.assertEqual(decision["integrity_version"], 1)
        self.assertEqual(self.host.calls, ["lock", ("refresh", False, False), ("key", False), ("legacy_context", 1)])

    def test_large_remote_listing_never_dispatches_or_mints_a_key(self) -> None:
        self.host.db.executemany(
            "insert into policy_decisions(decision_id,harness,scope,artifact_id,action,source,updated_at)"
            " values (?,'claude-code','artifact','many','allow','cloud-sync','2026-12-21')",
            [(index,) for index in range(100, 1200)],
        )
        self.host.db.commit()
        with patch.object(projection, "projection_available", return_value=True):
            rows = self.host.list_policy_decisions("claude-code")
        self.assertEqual(len(rows), 1101)
        self.assertEqual(self.host.calls, ["lock", ("legacy_context", 1101)])

    def test_large_optional_context_or_state_marker_selects_legacy(self) -> None:
        self.host.db.execute("insert into runtime_receipts(scanner_evidence_json) values (?)", ("x" * 500_000,))
        self.host.db.commit()
        with patch.object(projection, "projection_available", return_value=True):
            rows = self.host.list_policy_decisions("claude-code")
        self.assertEqual([row["decision_id"] for row in rows], [2])
        self.assertEqual(self.host.calls, ["lock", ("legacy_context", 1)])
        self.host.calls.clear()
        self.host.db.execute("delete from runtime_receipts")
        self.host.db.execute("insert into sync_state values ('policy_integrity',?)", ("x" * 500_000,))
        self.host.db.commit()
        with patch.object(projection, "projection_available", return_value=True):
            decision = self.host.get_policy_decision(1)
        self.assertEqual(decision["decision_id"], 1)
        self.assertEqual(self.host.calls, ["lock", ("refresh", False, False), ("key", False), ("legacy_context", 1)])

    def test_budget_exact_count_boundary_and_read_only_parameter_binding(self) -> None:
        import sqlite3

        from codex_plugin_scanner.guard import store_policy_projection_budget as budget

        db = self.host.db
        writes_before = db.total_changes
        allowed = {sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION}
        db.set_authorizer(lambda action, *_args: sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY)
        try:
            with patch.object(budget, "_MAX_ROWS", 2), patch.object(budget, "_MAX_CONTEXT_ROWS", 1):
                self.assertTrue(budget.projection_fits(db, _SELECTION))  # exactly 2 visible rows
                self.assertTrue(budget.projection_fits(db, {"selection": "list", "harness": "x' OR 1=1 --"}))
                with patch.object(budget, "_MAX_ROWS", 1):
                    self.assertFalse(budget.projection_fits(db, _SELECTION))
            self.assertEqual(db.total_changes, writes_before)
        finally:
            db.set_authorizer(None)
        db.execute("insert into runtime_receipts(receipt_id) values ('one'), ('two')")
        db.commit()
        with patch.object(budget, "_MAX_CONTEXT_ROWS", 2):
            self.assertTrue(budget.projection_fits(db, _SELECTION))
        with patch.object(budget, "_MAX_CONTEXT_ROWS", 1):
            self.assertFalse(budget.projection_fits(db, _SELECTION))

    def test_refresh_marker_reserve_covers_absent_and_short_marker(self) -> None:
        from codex_plugin_scanner.guard import store_policy_projection_budget as budget

        db = self.host.db
        selection = {"selection": "get", "decision_id": 1}
        for marker in (None, "{}"):
            with self.subTest(marker=marker):
                db.execute("delete from sync_state")
                if marker is not None:
                    db.execute("insert into sync_state values ('policy_integrity',?)", (marker,))
                db.commit()
                # Tune only the synthetic admission budget; the real row and
                # marker calculations remain unchanged.
                with patch.object(budget, "_BUDGET", 8_000):
                    with patch.object(budget, "_MARKER_REFRESH_RESERVE", 0):
                        self.assertTrue(budget.projection_fits(db, selection))
                    self.assertFalse(budget.projection_fits(db, selection))
                    self.host.calls.clear()
                    with patch.object(projection, "projection_available", return_value=True):
                        self.assertEqual(self.host.get_policy_decision(1)["decision_id"], 1)
                    self.assertFalse(
                        any(
                            isinstance(call, tuple) and call[0] in {projection._PLAN, projection._PROJECT}
                            for call in self.host.calls
                        )
                    )

    def test_marker_reserve_covers_actual_refresh_payload(self) -> None:
        from codex_plugin_scanner.guard import store_policy_projection_budget as budget
        from codex_plugin_scanner.guard.local_trust_contract import LOCAL_TRUST_DEGRADED_REASON_LABELS
        from codex_plugin_scanner.guard.store_base import _POLICY_INTEGRITY_KEY_REF
        from codex_plugin_scanner.guard.store_secret_policy_integrity import StoreSecretPolicyIntegrityMixin

        host = PendingGenerationHost(None)
        self.addCleanup(host.db.close)
        host.trusted = {
            "version": 1,
            "generation": (1 << 63) - 1,
            "pending_generation": None,
            "cutover_complete": False,
        }
        base_ref = StoreSecretPolicyIntegrityMixin._build_scoped_secret_ref(host, _POLICY_INTEGRITY_KEY_REF)
        key_id = StoreSecretPolicyIntegrityMixin._versioned_secret_ref(base_ref, "f" * 64)
        with (
            patch.object(
                host, "_policy_integrity_path_warnings", return_value=list(LOCAL_TRUST_DEGRADED_REASON_LABELS)
            ),
            patch.object(host, "_policy_integrity_backend_name", return_value="encrypted-file"),
            patch.object(host, "_policy_integrity_secret_material", return_value=(_KEY, key_id)),
            host._connect() as connection,
        ):
            state = host._refresh_policy_integrity_state(connection, now="2026-12-23", create_key=False)
        payload = host.db.execute("select payload_json from sync_state where state_key='policy_integrity'").fetchone()[
            0
        ]
        self.assertEqual(json.loads(payload), state)
        self.assertLessEqual(len(payload.encode("utf-8")), budget._MARKER_REFRESH_RESERVE)
