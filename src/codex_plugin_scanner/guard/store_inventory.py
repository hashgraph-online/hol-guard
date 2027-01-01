"""GuardStore domain mixin extracted from store.py.

Artifact snapshots, diffs, inventory, capabilities, provenance cache and the
attestation sequence run in the native resident (``guard_store`` op), which owns
the SQL and the decision-contract canonicalization. Python serializes the
inputs and shapes the decoded rows; it never recomputes what the resident
persists. Writes to the local device row run there too; reads of it and of
the connected workspace stay here, because the cloud capability checks read
them before the native store is provisioned.
"""

# pyright: reportAttributeAccessIssue=false, reportUndefinedVariable=false

from __future__ import annotations

import platform

from .models import GuardAction

# ruff: noqa: F403,F405
from .store_base import *


def inventory_artifact_wire(
    *,
    artifact: GuardArtifact,
    artifact_hash: str,
    policy_action: GuardAction,
    changed: bool,
    now: str,
    approved: bool,
) -> dict[str, object]:
    launch_command = None
    if artifact.command:
        launch_command = " ".join([artifact.command, *artifact.args]).strip()
    return {
        "artifact_id": artifact.artifact_id,
        "harness": artifact.harness,
        "artifact_name": artifact.name,
        "artifact_type": artifact.artifact_type,
        "source_scope": artifact.source_scope,
        "config_path": artifact.config_path,
        "publisher": artifact.publisher,
        "origin_url": artifact.url,
        "launch_command": launch_command,
        "transport": artifact.transport,
        "artifact_hash": artifact_hash,
        "policy_action": policy_action,
        "changed": changed,
        "approved": approved,
        "now": now,
    }


# Sync payload naming the label someone set with ``hol-guard device label set``.
DEVICE_LABEL_CHOICE_KEY = "device_label_choice"
# Labels Guard seeds or falls back to before anyone names the machine.
GENERIC_DEVICE_LABELS = frozenset({"", "local machine", "local-device", "this machine", "localhost"})


def machine_display_name() -> str | None:
    """The host name without its domain (``Ada-MacBook-Pro`` from ``Ada-MacBook-Pro.local``)."""

    name = platform.node().strip().split(".", 1)[0].strip()
    if name.lower() in GENERIC_DEVICE_LABELS:
        return None
    return name[:120]


def effective_device_label(label: str, *, chosen: bool = False) -> str:
    """The label Guard Cloud shows: the user's label, or the host name while it is still generic.

    A label set with ``hol-guard device label set`` always wins; a seeded label such as
    "Local machine" would make every machine in a fleet look the same.
    """

    if chosen or label.strip().lower() not in GENERIC_DEVICE_LABELS:
        return label
    return machine_display_name() or label


class StoreInventoryMixin:
    def save_snapshot(
        self,
        harness: str,
        artifact_id: str,
        snapshot: dict[str, object],
        artifact_hash: str,
        now: str,
    ) -> None:
        self._native_store_call(
            "save_artifact_snapshot",
            {
                "harness": harness,
                "artifact_id": artifact_id,
                "snapshot_json": json.dumps(snapshot),
                "artifact_hash": artifact_hash,
                "now": now,
            },
        )

    def get_snapshot(self, harness: str, artifact_id: str) -> dict[str, object] | None:
        row = self._native_store_call("get_artifact_snapshot", {"harness": harness, "artifact_id": artifact_id})
        if row is None:
            return None
        return json.loads(str(row["snapshot_json"]))

    def list_snapshots(self, harness: str) -> dict[str, dict[str, object]]:
        rows = self._resident_inventory_rows("list_artifact_snapshots", {"harness": harness})
        return {str(row["artifact_id"]): json.loads(str(row["snapshot_json"])) for row in rows}

    def delete_snapshot(self, harness: str, artifact_id: str) -> None:
        self._native_store_call("delete_artifact_snapshot", {"harness": harness, "artifact_id": artifact_id})

    def record_diff(
        self,
        harness: str,
        artifact_id: str,
        changed_fields: list[str],
        previous_hash: str | None,
        current_hash: str,
        now: str,
    ) -> None:
        self._native_store_call(
            "record_artifact_diff",
            {
                "harness": harness,
                "artifact_id": artifact_id,
                "changed_fields_json": json.dumps(changed_fields),
                "previous_hash": previous_hash,
                "current_hash": current_hash,
                "now": now,
            },
        )

    def try_record_consumer_artifact_persistence(
        self,
        *,
        artifact: GuardArtifact,
        harness: str,
        evidence: Mapping[str, Any],
        snapshot: dict[str, object],
        policy_action: GuardAction,
        approved: bool,
        advance_snapshot: bool,
        cache_provenance: bool,
        now: str,
    ) -> bool:
        """Select one atomic resident write, or the old route before dispatch."""
        from .native_guard_store import (
            CONSUMER_PERSISTENCE_FEATURE,
            CONSUMER_PERSISTENCE_UNSUPPORTED,
            GUARD_STORE_FEATURE,
            GUARD_STORE_MAX_REQUEST_BYTES,
            HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE,
        )
        from .native_runtime import native_runtime_status

        if harness != artifact.harness:
            return False
        if (
            advance_snapshot
            and not approved
            and (
                harness != "codex"
                or artifact.artifact_type != "skill"
                or policy_action != "allow"
                or cache_provenance
                or artifact.metadata.get("enabled") is not False
                or artifact.runtime_private_metadata.get("inventory_only") is not True
            )
        ):
            return False
        status = native_runtime_status()
        if (
            not status.available
            or not status.compatible
            or status.identity is None
            or status.capabilities is None
            or not {GUARD_STORE_FEATURE, CONSUMER_PERSISTENCE_FEATURE, HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE}
            <= set(status.capabilities.features)
        ):
            return False
        current_hash = str(evidence["current_hash"])
        try:
            snapshot_json = (
                json.dumps({**snapshot, "artifact_hash": current_hash}, allow_nan=False) if advance_snapshot else None
            )
            # Check actual code points, not JSON escapes: astral characters
            # are valid Unicode even when Python writes a surrogate pair.
            if advance_snapshot:
                pending: list[tuple[object, int]] = [(snapshot, 0)]
                while pending:
                    value, depth = pending.pop()
                    if depth >= 100:
                        return False
                    if isinstance(value, str) and any(0xD800 <= ord(char) <= 0xDFFF for char in value):
                        return False
                    if isinstance(value, dict):
                        pending.extend((item, depth + 1) for item in value)
                        pending.extend((item, depth + 1) for item in value.values())
                    elif isinstance(value, (list, tuple)):
                        pending.extend((item, depth + 1) for item in value)
            previous = evidence.get("previous_hash")
            args: dict[str, object] = {
                "inventory": inventory_artifact_wire(
                    artifact=artifact,
                    artifact_hash=current_hash,
                    policy_action=policy_action,
                    changed=bool(evidence["changed"]),
                    now=now,
                    approved=approved,
                ),
                "capability_json": json.dumps(evidence["capability_snapshot"]),
                "provenance_json": json.dumps(evidence["provenance"]) if cache_provenance else None,
                "diff": (
                    {
                        "changed_fields_json": json.dumps(list(evidence["changed_fields"])),
                        "previous_hash": previous if isinstance(previous, str) else None,
                    }
                    if evidence["changed"]
                    else None
                ),
                "snapshot_json": snapshot_json,
            }
            if len(json.dumps(args)) > GUARD_STORE_MAX_REQUEST_BYTES - 8192:
                return False
        except (KeyError, TypeError, ValueError, RecursionError):
            # No IPC has happened. The old caller preserves its original
            # serialization error precedence and earlier writes.
            return False
        answer = self._native_store_call_selected(
            "record_consumer_artifact_persistence", args, selected_runtime_status=status
        )
        if answer is CONSUMER_PERSISTENCE_UNSUPPORTED:
            # The authenticated foreign resident refused before any write.
            return False
        if answer is not None:
            raise ValueError("native consumer artifact persistence returned an unexpected answer")
        return True

    def record_inventory_artifact(
        self,
        *,
        artifact: GuardArtifact,
        artifact_hash: str,
        policy_action: GuardAction,
        changed: bool,
        now: str,
        approved: bool,
    ) -> None:
        self._native_store_call(
            "record_inventory_artifact",
            inventory_artifact_wire(
                artifact=artifact,
                artifact_hash=artifact_hash,
                policy_action=policy_action,
                changed=changed,
                now=now,
                approved=approved,
            ),
        )

    def mark_inventory_removed(
        self,
        *,
        harness: str,
        artifact_id: str,
        policy_action: GuardAction,
        artifact_hash: str,
        now: str,
    ) -> None:
        self._native_store_call(
            "mark_inventory_removed",
            {
                "harness": harness,
                "artifact_id": artifact_id,
                "policy_action": policy_action,
                "artifact_hash": artifact_hash,
                "now": now,
            },
        )

    def list_inventory(self, harness: str | None = None) -> list[dict[str, object]]:
        return self._resident_inventory_rows("list_artifact_inventory", {"harness": harness})

    def _resident_inventory_rows(self, method: str, args: dict[str, object]) -> list[dict[str, object]]:
        """Follow resident pages until the ordered result is exhausted.

        Each reply stays under the resident response cap. A resident failure or a
        cursor that does not advance raises, and the rows already collected are
        not returned as a complete inventory.
        """

        rows: list[dict[str, object]] = []
        cursor: dict[str, object] | None = None
        while True:
            page_args = dict(args)
            if cursor is not None:
                page_args["after"] = cursor
            page = self._native_store_call(method, page_args)
            if not isinstance(page, dict):
                raise ValueError("native_inventory_page_invalid")
            batch = page.get("rows")
            if not isinstance(batch, list) or not all(isinstance(row, dict) for row in batch):
                raise ValueError("native_inventory_page_invalid")
            rows.extend(dict(row) for row in batch)
            following = page.get("next")
            if following is None:
                return rows
            if not isinstance(following, dict) or following == cursor:
                raise ValueError("native_inventory_page_stalled")
            cursor = dict(following)

    def find_inventory_item(self, artifact_id: str) -> dict[str, object] | None:
        return self._native_store_call("find_artifact_inventory_item", {"artifact_id": artifact_id})

    def save_artifact_capability(
        self,
        *,
        harness: str,
        artifact_id: str,
        capability_snapshot: dict[str, object],
        now: str,
    ) -> None:
        self._native_store_call(
            "save_artifact_capability",
            {
                "harness": harness,
                "artifact_id": artifact_id,
                "capability_json": json.dumps(capability_snapshot),
                "now": now,
            },
        )

    def get_artifact_capability(self, harness: str, artifact_id: str) -> CapabilitySet | None:
        row = self._native_store_call("get_artifact_capability", {"harness": harness, "artifact_id": artifact_id})
        if row is None:
            return None
        payload = json.loads(str(row["capability_json"]))
        if not isinstance(payload, dict):
            return None
        return CapabilitySet(
            network_hosts=tuple(_string_list(payload.get("network_hosts"))),
            network_schemes=tuple(_string_list(payload.get("network_schemes"))),
            filesystem_paths=tuple(_string_list(payload.get("filesystem_paths"))),
            secret_classes=tuple(_string_list(payload.get("secret_classes"))),
            subprocess_invocation=bool(payload.get("subprocess_invocation")),
            interpreters=tuple(_string_list(payload.get("interpreters"))),
            shell_wrappers=tuple(_string_list(payload.get("shell_wrappers"))),
            publisher=payload.get("publisher") if isinstance(payload.get("publisher"), str) else None,
            transport=_transport_value(payload.get("transport")),
        )

    def upsert_provenance_cache(self, *, artifact_hash: str, payload: dict[str, object], now: str) -> None:
        self._native_store_call(
            "upsert_provenance_cache",
            {"artifact_hash": artifact_hash, "payload_json": json.dumps(payload), "now": now},
        )

    def _device_row_args(self) -> dict[str, object]:
        """What the resident needs to recreate a missing device row."""

        return {"new_device_id": uuid4().hex, "created_at": _now()}

    def get_or_create_installation_id(self) -> str:
        with self._connect() as connection:
            self._ensure_local_device(connection)
            row = connection.execute(
                "select installation_id from guard_devices where device_key = ?",
                (_DEVICE_ROW_KEY,),
            ).fetchone()
        if row is None:
            raise RuntimeError("Guard local device row was not initialized.")
        return str(row["installation_id"])

    def set_device_label(self, label: str, now: str) -> dict[str, str]:
        normalized_label = label.strip() or "Local machine"
        self._native_store_call("set_device_label", {**self._device_row_args(), "label": normalized_label, "now": now})
        # A chosen label is kept even when it reads like a default ("Local machine");
        # clearing the label hands the name back to the host name.
        self.set_sync_payload(DEVICE_LABEL_CHOICE_KEY, {"label": normalized_label if label.strip() else None}, now)
        return self.get_device_metadata()

    def device_display_name(self, label: str) -> str:
        """``effective_device_label`` for the stored label, honouring an explicit choice.

        Sync, policy matching and approval checks all name the machine through this
        method, so a policy scoped to the name Guard Cloud shows matches everywhere.
        """

        try:
            choice = self.get_sync_payload(DEVICE_LABEL_CHOICE_KEY)
        except (OSError, RuntimeError, ValueError):
            choice = None
        chosen = isinstance(choice, dict) and choice.get("label") == label
        return effective_device_label(label, chosen=chosen)

    def rotate_installation_id(self, now: str) -> dict[str, str]:
        return self._native_store_call(
            "rotate_installation_id", {**self._device_row_args(), "installation_id": uuid4().hex, "now": now}
        )

    def get_device_metadata(self) -> dict[str, str]:
        with self._connect() as connection:
            self._ensure_local_device(connection)
            row = connection.execute(
                "select installation_id, device_label from guard_devices where device_key = ?",
                (_DEVICE_ROW_KEY,),
            ).fetchone()
        if row is None:
            raise RuntimeError("Guard local device metadata is unavailable.")
        return {
            "installation_id": str(row["installation_id"]),
            "device_label": str(row["device_label"]),
        }

    def get_cloud_workspace_id(self) -> str | None:
        """The connected Guard Cloud workspace, as the native store reads it.

        Only the id leaves the store. A credential record that cannot be
        decoded raises ``ValueError``, as decoding it here did.
        """

        answer = self._native_store_call("cloud_workspace_id", {})
        if not isinstance(answer, dict):
            raise sqlite3.DatabaseError("native_cloud_workspace_id_invalid")
        if answer == {"state": "malformed"}:
            raise ValueError("Guard Cloud credential record is not valid JSON.")
        workspace_id = answer.get("workspace_id")
        if set(answer) != {"state", "workspace_id"} or answer.get("state") != "present":
            raise sqlite3.DatabaseError("native_cloud_workspace_id_invalid")
        if workspace_id is not None and not isinstance(workspace_id, str):
            raise sqlite3.DatabaseError("native_cloud_workspace_id_invalid")
        return workspace_id

    def next_aibom_trust_attestation_sequence(self, now: str) -> int:
        return int(self._native_store_call("next_aibom_trust_attestation_sequence", {"now": now}))
