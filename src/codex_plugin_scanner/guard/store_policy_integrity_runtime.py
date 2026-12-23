"""GuardStore domain mixin extracted from store.py."""

# pyright: reportAttributeAccessIssue=false, reportUndefinedVariable=false

from __future__ import annotations

# ruff: noqa: F403,F405
import logging
from typing import TYPE_CHECKING, cast

from .native_guard_store import NativeGuardStoreUnavailable
from .native_policy_integrity_rows import PolicyRowVerifyItem, discard_row_signing_verifier_key
from .native_store_policy import encode_key
from .store_base import *

if TYPE_CHECKING:
    from .store import GuardStore

_LOGGER = logging.getLogger(__name__)


def _set_private_mode_compat(path: Path, mode: int) -> None:
    store_module = sys.modules.get("codex_plugin_scanner.guard.store")
    setter = (
        getattr(store_module, "_set_private_mode", _set_private_mode) if store_module is not None else _set_private_mode
    )
    setter(path, mode)


_POLICY_SOURCE_CONTEXT_KEYS = frozenset(
    {"source_receipt_id", "remembered_command", "remembered_context", "workspace_label", "source_scope_path"}
)


def _optional_text(value: object) -> str | None:
    return str(value) if value is not None else None


class StorePolicyIntegrityAdminMixin:
    @staticmethod
    def _policy_integrity_summary_payload(
        *,
        generated_at: str,
        harness: str | None,
        state: Mapping[str, object],
        counts: Mapping[str, int],
    ) -> dict[str, object]:
        return {
            "generated_at": generated_at,
            "harness": harness,
            "backend": state.get("backend"),
            "cutover_complete": state.get("cutover_complete"),
            "mode": state.get("mode"),
            "enforcement": state.get("enforcement"),
            "generation": state.get("generation"),
            "key_id": state.get("key_id"),
            "degraded_reasons": state.get("degraded_reasons", []),
            "trust_status": TrustStatus.from_policy_integrity_state(dict(state)).to_dict(),
            "counts": dict(counts),
            "local_rows_scanned": sum(counts.values()),
        }

    def list_policy_decisions(self, harness: str | None = None) -> list[dict[str, object]]:
        from .store_policy_projection import project_policy_decisions, projection_available

        store = cast("GuardStore", self)
        if projection_available(store):
            rows = project_policy_decisions(store, selection={"selection": "list", "harness": harness}, now=_now())
            if rows is not None:
                return rows
        query = """
            select decision_id, harness, scope, artifact_id, artifact_hash, workspace, publisher,
                   action, reason, owner, source, expires_at, updated_at,
                   policy_document_schema_version, policy_document_id, policy_document_digest,
                   policy_rule_id, policy_provenance_json, integrity_version, integrity_generation,
                   payload_hash, payload_mac, integrity_key_id, signed_at
            from policy_decisions
        """
        params: tuple[object, ...] = (_APPROVAL_GATE_POLICY_SOURCE,)
        conditions = ["not (source = ? and expires_at is not null)"]
        if harness is not None:
            conditions.append("harness = ?")
            params = (_APPROVAL_GATE_POLICY_SOURCE, harness)
        query += " where " + " and ".join(conditions)
        query += " order by updated_at desc"
        with self._connect() as connection:
            rows = connection.execute(query, params).fetchall()
            needs_local_integrity = any(not is_remote_policy_source(str(row["source"])) for row in rows)
            state: Mapping[str, object] | None = None
            key: bytes | None = None
            key_id: str | None = None
            trusted_generation: int | None = None
            if needs_local_integrity:
                state = self._refresh_policy_integrity_state(connection, now=_now(), create_key=True)
                key, key_id = self._policy_integrity_secret_material(create=True)
                trusted_generation = _mapping_int(state, "generation")
            local_rows = [row for row in rows if not is_remote_policy_source(str(row["source"]))]
            local_results = iter(
                self._policy_integrity_results_for_rows(
                    local_rows,
                    mode=str(state.get("mode") or "degraded"),
                    key=key,
                    key_id=key_id,
                    trusted_generation=trusted_generation,
                )
                if state is not None
                else []
            )
            items: list[dict[str, object]] = []
            for row in rows:
                payload = self._policy_decision_dict_from_row(row)
                if not is_remote_policy_source(str(row["source"])):
                    if state is None:
                        continue
                    integrity_result = next(local_results)
                    payload["integrity_status"] = integrity_result.status
                    payload["integrity_message"] = integrity_result.message
                    payload["integrity_mode"] = state.get("mode")
                    payload["integrity_enforcement"] = state.get("enforcement")
                items.append(payload)
        self._attach_policy_source_contexts(items)
        return items

    def get_policy_decision(self, decision_id: int) -> dict[str, object] | None:
        from .store_policy_decision import get_policy_decision_payload
        from .store_policy_projection import project_policy_decisions, projection_available

        store = cast("GuardStore", self)
        if projection_available(store):
            rows = project_policy_decisions(
                store, selection={"selection": "get", "decision_id": decision_id}, now=_now()
            )
            if rows is not None:
                return rows[0] if rows else None
        return get_policy_decision_payload(
            self,
            decision_id=decision_id,
            approval_gate_policy_source=_APPROVAL_GATE_POLICY_SOURCE,
            now=_now(),
        )

    def _attach_policy_source_contexts(self, items: Sequence[dict[str, object]]) -> None:
        """Add the remembered command and workspace context chosen by the native store.

        Call this after the store connection is closed: the native store may need
        to provision its verifier key, which opens the store separately. When the
        native store is unavailable, busy or answers out of contract, the items keep
        their policy fields and carry no remembered context; nothing is derived
        locally. The context is display-only, so a failed lookup never fails the
        listing or a repair that has already committed.
        """

        if not items:
            return
        request = [
            {
                "harness": str(item["harness"]),
                "artifact_id": _optional_text(item.get("artifact_id")),
                "artifact_hash": _optional_text(item.get("artifact_hash")),
                "workspace": _optional_text(item.get("workspace")),
                "reason": _optional_text(item.get("reason")),
                "action": _optional_text(item.get("action")),
                "updated_at": _optional_text(item.get("updated_at")),
            }
            for item in items
        ]
        try:
            payload = self._native_store_call("policy_source_contexts", {"items": request})
        except NativeGuardStoreUnavailable as error:
            _LOGGER.warning("policy source context unavailable: %s", error.reason)
            return
        except (sqlite3.DatabaseError, TimeoutError, ValueError) as error:
            _LOGGER.warning("policy source context lookup failed: %s", type(error).__name__)
            return
        contexts = _valid_policy_source_contexts(payload, count=len(items))
        if contexts is None:
            _LOGGER.warning("policy source context lookup failed: native_policy_source_context_invalid")
            return
        for item, context in zip(items, contexts, strict=True):
            if context is not None:
                item.update(context)

    @staticmethod
    def _policy_decision_dict_from_row(row: sqlite3.Row) -> dict[str, object]:
        harness = str(row["harness"])
        artifact_id = row["artifact_id"]
        artifact_hash = row["artifact_hash"]
        workspace = row["workspace"]
        payload: dict[str, object] = {
            "decision_id": int(row["decision_id"]),
            "harness": harness,
            "scope": str(row["scope"]),
            "artifact_id": artifact_id,
            "artifact_hash": artifact_hash,
            "workspace": workspace,
            "publisher": row["publisher"],
            "action": str(row["action"]),
            "reason": row["reason"],
            "owner": row["owner"],
            "source": str(row["source"]),
            "expires_at": row["expires_at"],
            "updated_at": str(row["updated_at"]),
        }
        row_keys = set(row.keys())
        for field in (
            "policy_document_schema_version",
            "policy_document_id",
            "policy_document_digest",
            "policy_rule_id",
            "policy_provenance_json",
        ):
            if field in row_keys and row[field] is not None:
                payload[field] = str(row[field])
        if row["integrity_version"] is not None:
            payload["integrity_version"] = int(row["integrity_version"])
        if row["integrity_generation"] is not None:
            payload["integrity_generation"] = int(row["integrity_generation"])
        if row["integrity_key_id"] is not None:
            payload["integrity_key_id"] = str(row["integrity_key_id"])
        if row["signed_at"] is not None:
            payload["signed_at"] = str(row["signed_at"])
        return payload

    @staticmethod
    def _load_local_policy_rows(
        connection: sqlite3.Connection,
        *,
        harness: str | None = None,
    ) -> list[sqlite3.Row]:
        query = f"""
            select decision_id, harness, scope, artifact_id, artifact_hash, workspace, publisher,
                   action, reason, owner, source, expires_at, updated_at, integrity_version,
                   integrity_generation,
                   payload_hash, payload_mac, integrity_key_id, signed_at
            from policy_decisions
            where source not in {_REMOTE_POLICY_SOURCE_PLACEHOLDERS}
        """
        params: tuple[object, ...] = _REMOTE_POLICY_SOURCE_PARAMS
        if harness is not None:
            query += " and harness = ?"
            params = (*params, harness)
        query += " order by updated_at desc"
        return connection.execute(query, params).fetchall()

    def _policy_integrity_scan(
        self,
        connection: sqlite3.Connection,
        *,
        now: str,
        harness: str | None = None,
        create_key: bool,
        include_items: bool,
    ) -> tuple[dict[str, object], dict[str, int], list[dict[str, object]]]:
        state = self._refresh_policy_integrity_state(connection, now=now, create_key=create_key)
        key, key_id = self._policy_integrity_secret_material(create=create_key)
        counts = {status: 0 for status in _POLICY_INTEGRITY_STATUSES}
        items: list[dict[str, object]] = []
        rows = self._load_local_policy_rows(connection, harness=harness)
        results = self._policy_integrity_results_for_rows(
            rows,
            mode=str(state.get("mode") or "degraded"),
            key=key,
            key_id=key_id,
            trusted_generation=_mapping_int(state, "generation"),
        )
        for row, integrity_result in zip(rows, results, strict=True):
            counts[integrity_result.status] += 1
            if not include_items:
                continue
            item = self._policy_decision_dict_from_row(row)
            item["integrity_status"] = integrity_result.status
            item["integrity_message"] = integrity_result.message
            item["integrity_mode"] = state.get("mode")
            item["integrity_enforcement"] = state.get("enforcement")
            items.append(item)
        return state, counts, items

    def _backup_policy_database(self, connection: sqlite3.Connection, *, now: str) -> str:
        timestamp = "".join(ch if ch.isalnum() else "-" for ch in now).strip("-") or "backup"
        backup_path = self.guard_home / f"guard.db.pre-integrity-{timestamp}"
        backup_connection = sqlite3.connect(backup_path)
        try:
            connection.backup(backup_connection)
        finally:
            backup_connection.close()
            if backup_path.exists():
                _set_private_mode_compat(backup_path, _GUARD_STORE_PRIVATE_FILE_MODE)
        return str(backup_path)

    def get_policy_integrity_status(self, harness: str | None = None) -> dict[str, object]:
        now = _now()
        with self._connect() as connection:
            state, counts, _items = self._policy_integrity_scan(
                connection,
                now=now,
                harness=harness,
                create_key=False,
                include_items=False,
            )
        return self._policy_integrity_summary_payload(
            generated_at=now,
            harness=harness,
            state=state,
            counts=counts,
        )

    def get_cached_policy_trust_status(self) -> dict[str, object]:
        state = self.get_cached_policy_integrity_state()
        return TrustStatus.from_policy_integrity_state(state).to_dict()

    def get_cached_policy_integrity_state(self) -> dict[str, object]:
        with self._connect() as connection:
            state = self._load_policy_integrity_state(connection) or {}
        return state

    def verify_policy_integrity(self, harness: str | None = None) -> dict[str, object]:
        now = _now()
        with self._connect() as connection:
            state, counts, items = self._policy_integrity_scan(
                connection,
                now=now,
                harness=harness,
                create_key=False,
                include_items=True,
            )
        self._attach_policy_source_contexts(items)
        invalid_items = [item for item in items if item.get("integrity_status") != "valid"]
        return {
            "generated_at": now,
            "harness": harness,
            "backend": state.get("backend"),
            "cutover_complete": state.get("cutover_complete"),
            "mode": state.get("mode"),
            "enforcement": state.get("enforcement"),
            "generation": state.get("generation"),
            "key_id": state.get("key_id"),
            "degraded_reasons": state.get("degraded_reasons", []),
            "trust_status": TrustStatus.from_policy_integrity_state(state).to_dict(),
            "counts": counts,
            "local_rows_scanned": sum(counts.values()),
            "items": invalid_items,
        }

    def ensure_policy_integrity_ready_for_write(
        self,
        *,
        harness: str | None = None,
        approval_gate_grant: ApprovalGateGrant | None = None,
        now: str | None = None,
    ) -> dict[str, object]:
        current_time = now or _now()
        before = self.get_policy_integrity_status(harness=harness)
        if _policy_integrity_ready_for_local_write(before):
            before["autorepair"] = {"attempted": False, "cleared": 0}
            return before

        attempts: list[dict[str, object]] = []
        if _policy_integrity_setup_safe_for_local_write(before):
            try:
                setup = self.setup_policy_integrity(harness=harness, now=current_time, include_items=False)
                attempts.append({"step": "setup", "mode": setup.get("mode"), "counts": setup.get("counts")})
                if _policy_integrity_ready_for_local_write(setup):
                    setup["autorepair"] = {"attempted": True, "cleared": 0, "steps": attempts}
                    self.add_event("policy_integrity.autorepaired", {"steps": attempts}, current_time)
                    return setup
            except Exception as error:  # pragma: no cover - exercised through final degraded status assertions.
                attempts.append({"step": "setup", "error": type(error).__name__})

        try:
            repair = self.repair_policy_integrity(
                clear_invalid=True,
                harness=harness,
                approval_gate_grant=approval_gate_grant,
                now=current_time,
                include_items=False,
            )
            attempts.append(
                {
                    "step": "clear_invalid",
                    "cleared": repair.get("cleared"),
                    "mode": repair.get("mode"),
                    "counts": repair.get("counts"),
                }
            )
            if _policy_integrity_ready_for_local_write(repair):
                repair["autorepair"] = {
                    "attempted": True,
                    "cleared": repair.get("cleared", 0),
                    "steps": attempts,
                }
                self.add_event("policy_integrity.autorepaired", {"steps": attempts}, current_time)
                return repair
        except Exception as error:
            attempts.append({"step": "clear_invalid", "error": type(error).__name__})

        final = self.get_policy_integrity_status(harness=harness)
        final["autorepair"] = {"attempted": True, "cleared": 0, "steps": attempts}
        self.add_event("policy_integrity.autorepair_failed", {"steps": attempts}, current_time)
        return final

    @serialize_policy_integrity_generation
    def repair_policy_integrity(
        self,
        *,
        clear_invalid: bool,
        harness: str | None = None,
        approval_gate_grant: ApprovalGateGrant | None = None,
        now: str | None = None,
        include_items: bool = True,
    ) -> dict[str, object]:
        current_time = now or _now()
        if clear_invalid:
            require_policy_clear(self.guard_home, approval_gate_grant=approval_gate_grant, now=current_time)
        next_control_state: dict[str, object] | None = None
        with self._connect() as connection:
            state = self._refresh_policy_integrity_state(connection, now=current_time, create_key=True)
            state = self._load_policy_integrity_state(connection) or state
            key, key_id = self._policy_integrity_secret_material(create=True)
            trusted_generation = _mapping_int(state, "generation")
            invalid_ids: list[int] = []
            rows = self._load_local_policy_rows(connection, harness=harness)
            results = self._policy_integrity_results_for_rows(
                rows,
                mode=str(state.get("mode") or "degraded"),
                key=key,
                key_id=key_id,
                trusted_generation=trusted_generation,
            )
            for row, integrity_result in zip(rows, results, strict=True):
                if integrity_result.status != "valid" and (decision_id := _int_value(row["decision_id"])) is not None:
                    invalid_ids.append(decision_id)
            cleared = 0
            if clear_invalid and invalid_ids:
                for chunk in _chunks(invalid_ids, _SQLITE_ID_BATCH_SIZE):
                    placeholders = ",".join("?" for _ in chunk)
                    cursor = connection.execute(
                        f"delete from policy_decisions where decision_id in ({placeholders})",
                        tuple(chunk),
                    )
                    cleared += int(cursor.rowcount if cursor.rowcount is not None else 0)
                if cleared > 0 and state.get("mode") == "protected":
                    trusted_state = self._load_policy_integrity_control_state(create=True)
                    if key is not None and key_id is not None and trusted_state is not None:
                        next_control_state = self._advance_policy_integrity_generation(
                            connection,
                            now=current_time,
                            key=key,
                            key_id=key_id,
                            trusted_state=trusted_state,
                        )
                        connection.commit()
            if (
                next_control_state is not None
                and self._finalize_policy_integrity_control_state(next_control_state) is False
            ):
                raise RuntimeError("Guard policy integrity control state could not be finalized.")
            state, counts, remaining_items = self._policy_integrity_scan(
                connection,
                now=current_time,
                harness=harness,
                create_key=True,
                include_items=include_items,
            )
            invalid_items = [item for item in remaining_items if item.get("integrity_status") != "valid"]
        if include_items:
            self._attach_policy_source_contexts(invalid_items)
        return {
            **self._policy_integrity_summary_payload(
                generated_at=current_time,
                harness=harness,
                state=state,
                counts=counts,
            ),
            "cleared": cleared,
            "clear_invalid": clear_invalid,
            **({"items": invalid_items} if include_items else {}),
        }

    @serialize_policy_integrity_generation
    def migrate_local_policy_integrity(
        self,
        *,
        preserve_decision_ids: set[int],
        clear_unselected: bool,
        harness: str | None = None,
        approval_gate_grant: ApprovalGateGrant | None = None,
        now: str,
    ) -> dict[str, object]:
        require_policy_clear(self.guard_home, approval_gate_grant=approval_gate_grant, now=now)
        next_control_state: dict[str, object] | None = None
        with self._connect() as connection:
            backup_path = self._backup_policy_database(connection, now=now)
            state = self._refresh_policy_integrity_state(
                connection,
                now=now,
                create_key=True,
                allow_cutover_resign=False,
            )
            if state.get("mode") != "protected":
                raise RuntimeError("Guard policy integrity migration requires a protected system keyring backend.")
            key, key_id = self._policy_integrity_secret_material(create=True)
            if key is None or key_id is None:
                raise RuntimeError("Guard could not access the policy integrity key.")
            trusted_state = self._load_policy_integrity_control_state(create=True)
            if trusted_state is None:
                raise RuntimeError("Guard could not access the policy integrity control state.")
            rows = self._load_local_policy_rows(connection, harness=harness)
            preserved = 0
            cleared = 0
            legacy_ids: list[int] = []
            unknown_key_ids: list[int] = []
            rollback_row_ids: list[int] = []
            blocked_preserve_row_ids: list[int] = []
            selected_preserved_ids: set[int] = set()
            trusted_generation = _mapping_int(trusted_state, "generation")
            results = self._verify_policy_rows(
                [
                    PolicyRowVerifyItem(_row_mapping(row), degraded_mode=False, trusted_generation=trusted_generation)
                    for row in rows
                ],
                key=key,
                key_id=key_id,
            )
            for row, integrity_result in zip(rows, results, strict=True):
                decision_id = int(row["decision_id"])
                if integrity_result.status not in _POLICY_INTEGRITY_MIGRATION_ELIGIBLE_STATUSES:
                    if integrity_result.status == "rollback_detected":
                        rollback_row_ids.append(decision_id)
                        if decision_id in preserve_decision_ids:
                            blocked_preserve_row_ids.append(decision_id)
                        elif clear_unselected:
                            cursor = connection.execute(
                                "delete from policy_decisions where decision_id = ?",
                                (decision_id,),
                            )
                            cleared += int(cursor.rowcount if cursor.rowcount is not None else 0)
                    continue
                if integrity_result.status == "missing_integrity":
                    legacy_ids.append(decision_id)
                else:
                    unknown_key_ids.append(decision_id)
                if decision_id in preserve_decision_ids:
                    selected_preserved_ids.add(decision_id)
                    preserved += 1
                elif clear_unselected:
                    cursor = connection.execute(
                        "delete from policy_decisions where decision_id = ?",
                        (decision_id,),
                    )
                    cleared += int(cursor.rowcount if cursor.rowcount is not None else 0)
            next_control_state = self._advance_policy_integrity_generation(
                connection,
                now=now,
                key=key,
                key_id=key_id,
                trusted_state=trusted_state,
                force_sign_decision_ids=selected_preserved_ids,
            )
            connection.commit()
            if (
                next_control_state is not None
                and self._finalize_policy_integrity_control_state(next_control_state) is False
            ):
                raise RuntimeError("Guard policy integrity control state could not be finalized.")
            final_state, counts, items = self._policy_integrity_scan(
                connection,
                now=now,
                harness=harness,
                create_key=True,
                include_items=True,
            )
        self._attach_policy_source_contexts(items)
        return {
            "generated_at": now,
            "harness": harness,
            "backup_path": backup_path,
            "backend": final_state.get("backend"),
            "cutover_complete": final_state.get("cutover_complete"),
            "mode": final_state.get("mode"),
            "enforcement": final_state.get("enforcement"),
            "generation": final_state.get("generation"),
            "key_id": final_state.get("key_id"),
            "degraded_reasons": final_state.get("degraded_reasons", []),
            "trust_status": TrustStatus.from_policy_integrity_state(final_state).to_dict(),
            "legacy_row_ids": legacy_ids,
            "rollback_row_ids": rollback_row_ids,
            "unknown_key_row_ids": unknown_key_ids,
            "blocked_preserve_row_ids": blocked_preserve_row_ids,
            "preserved": preserved,
            "cleared": cleared,
            "counts": counts,
            "local_rows_scanned": sum(counts.values()),
            "items": [item for item in items if item.get("integrity_status") != "valid"],
        }

    @serialize_policy_integrity_generation
    def setup_policy_integrity(
        self,
        *,
        harness: str | None = None,
        now: str,
        include_items: bool = True,
    ) -> dict[str, object]:
        next_control_state: dict[str, object] | None = None
        with self._connect() as connection:
            state = self._refresh_policy_integrity_state(
                connection,
                now=now,
                create_key=True,
                allow_cutover_resign=False,
            )
            key, key_id = self._policy_integrity_secret_material(create=True)
            trusted_state = self._load_policy_integrity_control_state(create=True)
            if not (
                state.get("mode") == "protected"
                and key is not None
                and key_id is not None
                and trusted_state is not None
            ):
                connection.rollback()
            else:
                rows = self._load_local_policy_rows(connection)
                results = self._policy_integrity_results_for_rows(
                    rows,
                    mode=str(state.get("mode") or "degraded"),
                    key=key,
                    key_id=key_id,
                    trusted_generation=_mapping_int(state, "generation"),
                )
                force_sign_ids = {
                    int(row["decision_id"])
                    for row, result in zip(rows, results, strict=True)
                    if result.status in _POLICY_INTEGRITY_MIGRATION_ELIGIBLE_STATUSES
                }
                next_control_state = self._advance_policy_integrity_generation(
                    connection,
                    now=now,
                    key=key,
                    key_id=key_id,
                    trusted_state=trusted_state,
                    force_sign_decision_ids=force_sign_ids,
                )
                connection.commit()
        if (
            next_control_state is not None
            and self._finalize_policy_integrity_control_state(next_control_state) is False
        ):
            raise RuntimeError("Guard policy integrity control state could not be finalized.")
        if include_items:
            return self.verify_policy_integrity(harness=harness)
        return self.get_policy_integrity_status(harness=harness)

    def reset_policy_integrity(
        self,
        *,
        harness: str | None = None,
        now: str,
    ) -> dict[str, object]:
        secret_store = self._policy_integrity_secret_store
        if secret_store is not None:
            secret_store.delete_secret(self._policy_integrity_key_ref)
            secret_store.delete_secret(self._policy_integrity_control_ref)
            discard_row_signing_verifier_key(Path(self.guard_home))
        self._clear_policy_integrity_cache()
        with self._connect() as connection:
            self._refresh_policy_integrity_state(
                connection,
                now=now,
                create_key=False,
                allow_cutover_resign=False,
            )
        return self.verify_policy_integrity(harness=harness)

    @serialize_policy_integrity_generation
    def clear_policy_decisions(
        self,
        harness: str | None = None,
        source: str | None = None,
        *,
        scope: str | None = None,
        artifact_id: str | None = None,
        artifact_hash: str | None = None,
        decision_ids: set[int] | None = None,
        artifact_id_is_null: bool = False,
        artifact_hash_is_null: bool = False,
        workspace: str | None = None,
        publisher: str | None = None,
        approval_gate_grant: ApprovalGateGrant | None = None,
    ) -> int:
        require_policy_clear(self.guard_home, approval_gate_grant=approval_gate_grant)
        if decision_ids is not None and not decision_ids:
            return 0
        current_time = _now()
        fields: dict[str, object] = {
            "harness": harness,
            "source": source,
            "scope": scope,
            "artifact_id": artifact_id,
            "artifact_hash": artifact_hash,
            "decision_ids": sorted(decision_ids) if decision_ids is not None else None,
            "artifact_id_is_null": artifact_id_is_null,
            "artifact_hash_is_null": artifact_hash_is_null,
            "workspace": workspace,
            "publisher": publisher,
            "now": current_time,
        }
        # The resident owns the filters and the delete. A clear that removes
        # a local row must advance the integrity generation, so the first call
        # deletes only when no local row matches; otherwise it reports
        # `needs_signing` and the second call carries the key.
        secret_material = self._policy_integrity_secret_material(create=True)
        with self._connect() as connection:
            state = self._refresh_policy_integrity_state(
                connection,
                now=current_time,
                create_key=True,
                secret_material=secret_material,
                allow_cutover_resign=False,
            )
        payload = self._native_store_call("clear_policy_decisions", {**fields, "unsigned_only": True})
        if isinstance(payload, dict) and payload.get("needs_signing") is True:
            integrity: dict[str, object] = {}
            key, key_id = secret_material
            if state.get("mode") == "protected" and key is not None and key_id is not None:
                trusted_state = self._load_policy_integrity_control_state(create=True)
                if trusted_state is not None:
                    integrity["current_generation"] = self._begin_policy_integrity_generation(trusted_state)
                    integrity["integrity_key_b64"] = encode_key(key)
                    integrity["integrity_key_id"] = key_id
            payload = self._native_store_call("clear_policy_decisions", {**fields, **integrity})
        if not isinstance(payload, dict) or not isinstance(payload.get("cleared"), int):
            raise RuntimeError("Guard policy decisions were not cleared.")
        next_control_state = payload.get("next_control_state")
        if next_control_state is not None:
            if not isinstance(next_control_state, dict):
                raise RuntimeError("Guard policy integrity control state is invalid.")
            if self._finalize_policy_integrity_control_state(next_control_state) is False:
                raise RuntimeError("Guard policy integrity control state could not be finalized.")
        return int(payload["cleared"])

    def get_latest_diff(self, harness: str, artifact_id: str) -> dict[str, object] | None:
        diff = self._native_store_call("artifact_latest_diff", {"harness": harness, "artifact_id": artifact_id})
        return diff if isinstance(diff, dict) else None


def _valid_policy_source_contexts(payload: object, *, count: int) -> list[dict[str, str] | None] | None:
    """Return the per-item contexts, or ``None`` when the reply is out of contract."""

    if not isinstance(payload, list) or len(payload) != count:
        return None
    contexts: list[dict[str, str] | None] = []
    for context in payload:
        if context is None:
            contexts.append(None)
            continue
        if (
            not isinstance(context, dict)
            or not context
            or not set(context) <= _POLICY_SOURCE_CONTEXT_KEYS
            or not all(isinstance(value, str) for value in context.values())
        ):
            return None
        contexts.append(context)
    return contexts
