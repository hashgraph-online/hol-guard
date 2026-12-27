from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ci.native_runtime.post_tool_review import response_from_payload
from ci.native_runtime.receipt_store_fixtures import write_native_receipt_fixture
from codex_plugin_scanner.guard.native_hook_review_input import native_review_input
from codex_plugin_scanner.guard.runtime.actions import (
    GuardActionEnvelope,
    normalize_harness_payload,
    stable_action_hash,
)
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.store_native_decision_receipts import native_decision_receipt_schema_statement
from tests.native_pretool_edge_fixtures import canonical_receipt_bytes, native_receipt_is_valid


def _receipt(**overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "schema": "guard-native-hook-decision-receipt.v1",
        "version": 1,
        "authority": "rust",
        "decision_id": "",
        "request_id": "request-1",
        "request_digest": "a" * 64,
        "harness": "claude-code",
        "event_name": "PostToolUse",
        "payload_kind": "inline",
        "policy_generation": 1,
        "policy_digest": "b" * 64,
        "rule_digest": "c" * 64,
        "runtime_identity": "d" * 64,
        "decision": "allow",
        "model_output_action": "allow_original",
        "policy_action": "allow",
        "observed_policy_action": None,
        "reason_code": "native_clean_output",
        "workspace_bound": True,
        "source_ref_external_allowed": False,
        "reviewed_output_sha256": None,
        "observe_mode": False,
        "deadline_budget_ms": 750,
    }
    value.update(overrides)
    identity = {
        "schema": "guard-native-hook-decision-identity.v1",
        "version": 1,
        **{
            key: value[key]
            for key in value
            if key
            not in {
                "schema",
                "version",
                "authority",
                "decision_id",
                "origin_authentication",
                "execution_intent_digest",
                "review_anchor_digest",
            }
        },
    }
    value["decision_id"] = hashlib.sha256(
        json.dumps(identity, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    return value


def test_receipt_is_strictly_redacted_and_identity_bound() -> None:
    receipt = _receipt()
    assert native_receipt_is_valid(receipt)
    with_raw = dict(receipt)
    with_raw["command"] = "private command"
    assert not native_receipt_is_valid(with_raw)
    with_bad_id = dict(receipt)
    with_bad_id["decision_id"] = "not-a-digest"
    assert not native_receipt_is_valid(with_bad_id)
    with_mutated_identity = dict(receipt)
    with_mutated_identity["reason_code"] = "native_other_reason"
    assert not native_receipt_is_valid(with_mutated_identity)


def test_business_review_binding_is_strict_and_changes_receipt_identity() -> None:
    ordinary = _receipt()
    business = _receipt(business_review_binding="e" * 64)
    assert native_receipt_is_valid(business)
    assert business["decision_id"] != ordinary["decision_id"]
    assert hashlib.sha256(canonical_receipt_bytes(business)).hexdigest() == business["decision_id"]
    for invalid in (None, "", "E" * 64, "e" * 63, "e" * 64 + "\n"):
        assert not native_receipt_is_valid(_receipt(business_review_binding=invalid))
    # Shared vector with native_hook_receipt::tests in the Rust producer.
    native_vector = _receipt(
        request_id="request",
        harness="codex",
        event_name="PreToolUse",
        policy_digest=None,
        rule_digest=None,
        runtime_identity=None,
        model_output_action="not_applicable",
        reason_code="test",
        deadline_budget_ms=100,
        business_review_binding="b" * 64,
    )
    assert native_receipt_is_valid(native_vector)
    assert native_vector["decision_id"] == "c3613993d236fb3d798bcbcd227fb80875328e5bb072590151e17bad67b424ed"


def test_origin_authentication_is_optional_and_not_decision_identity() -> None:
    legacy = _receipt()
    sealed = _receipt(origin_authentication="e" * 64)
    assert native_receipt_is_valid(sealed)
    assert sealed["decision_id"] == legacy["decision_id"]
    assert canonical_receipt_bytes(sealed) == canonical_receipt_bytes(legacy)

    malformed = dict(sealed)
    malformed["origin_authentication"] = "E" * 64
    assert not native_receipt_is_valid(malformed)
    for field in _receipt():
        missing_required = dict(sealed)
        _ = missing_required.pop(field)
        assert not native_receipt_is_valid(missing_required)
    unknown = dict(sealed)
    unknown["unexpected"] = True
    assert not native_receipt_is_valid(unknown)


def test_execution_intent_evidence_is_optional_and_not_decision_identity() -> None:
    legacy = _receipt()
    evidence = _receipt(execution_intent_digest="f" * 64)
    assert native_receipt_is_valid(evidence)
    assert evidence["decision_id"] == legacy["decision_id"]
    assert canonical_receipt_bytes(evidence) == canonical_receipt_bytes(legacy)
    for invalid in (None, 1, "", "f" * 63, "F" * 64, "f" * 65):
        malformed = dict(evidence)
        malformed["execution_intent_digest"] = invalid
        assert not native_receipt_is_valid(malformed)


def test_review_anchor_is_optional_and_not_decision_identity() -> None:
    legacy = _receipt()
    anchored = _receipt(review_anchor_digest="a" * 64)
    assert native_receipt_is_valid(anchored)
    assert anchored["decision_id"] == legacy["decision_id"]
    assert canonical_receipt_bytes(anchored) == canonical_receipt_bytes(legacy)
    for invalid in (None, 1, "", "a" * 63, "A" * 64, "a" * 65):
        malformed = dict(anchored)
        malformed["review_anchor_digest"] = invalid
        assert not native_receipt_is_valid(malformed)


def _review_envelope(payload: Mapping[str, object], receipt: dict[str, object], workspace: Path) -> dict[str, object]:
    review = {
        "result": {"decision": "review", "reason": "Review this command."},
        "native_receipt": receipt,
        "request_id": uuid.uuid4().hex,
        "approval_center_url": "http://127.0.0.1:4781/approvals",
        "guard_home": str(workspace),
        "review_binding": None,
        "exact_token": None,
        "once_only_reason": None,
        "queue_group_id": None,
        "bound_bash": None,
    }
    facts = native_review_input("cursor", payload, review, workspace=workspace, home_dir=workspace)
    # Each review queues in its own home so no earlier pending row answers for it.
    store = GuardStore(workspace / uuid.uuid4().hex)
    row = store.queue_native_review(None, datetime.now(tz=timezone.utc).isoformat(), review_input=facts)
    assert row is not None
    envelope = row["action_envelope_json"]
    assert isinstance(envelope, dict)
    return envelope


def test_sealed_receipt_is_detached_without_raw_input_leakage(tmp_path: Path) -> None:
    receipt = _receipt(origin_authentication="f" * 64)
    tool_input = {"command": "cat .env", "token": "private-token-value"}
    payload = {
        "tool_name": "Shell",
        "tool_input": tool_input,
    }
    envelope = _review_envelope(payload, receipt, tmp_path)
    detached = envelope.get("native_origin_receipt")
    assert isinstance(detached, dict)
    assert detached == receipt
    receipt["origin_authentication"] = "a" * 64
    assert detached["origin_authentication"] == "f" * 64
    assert "private-token-value" not in json.dumps(envelope, sort_keys=True)
    tool_input["token"] = "changed-after-normalization"
    assert "changed-after-normalization" not in json.dumps(envelope, sort_keys=True)

    stored = GuardActionEnvelope.from_dict(envelope)
    fresh = (
        normalize_harness_payload("cursor", "PreToolUse", payload, workspace=tmp_path, home_dir=tmp_path)
        .with_pre_execution_result("review")
        .to_dict()
    )
    assert stored.action_id == fresh["action_id"]
    assert stable_action_hash(stored) == stable_action_hash(GuardActionEnvelope.from_dict(fresh))

    shell = {"tool_name": "Shell", "tool_input": {"command": "cat .env"}}
    legacy = _review_envelope(shell, _receipt(), tmp_path)
    assert "native_origin_receipt" not in legacy

    malformed_envelope = _review_envelope(shell, _receipt(origin_authentication="b" * 63), tmp_path)
    assert "native_origin_receipt" not in malformed_envelope


def test_prompt_receipt_requires_matching_native_prompt_result() -> None:
    receipt = _receipt(
        event_name="UserPromptSubmit",
        decision="deny",
        model_output_action="not_applicable",
        policy_action="block",
        reason_code="native_guard_bypass_prompt",
        prompt_risk_classes=["local_env_read", "exfil_intent", "guard_bypass_intent"],
    )
    result = {
        "schema": "guard-pre-tool-result.v1",
        "authority": "rust",
        "decision": "deny",
        "policy_action": "block",
        "minimum_action": "block",
        "reason_code": "native_guard_bypass_prompt",
        "prompt_risk_classes": ["local_env_read", "exfil_intent", "guard_bypass_intent"],
        "action": {"event": "UserPromptSubmit", "action_type": "prompt"},
    }
    edge = {
        "schema": "guard-hook-edge-result.v2",
        "authority": "rust",
        "harness": "claude-code",
        "event_name": "UserPromptSubmit",
        "payload_kind": "inline",
        "requires_approval": False,
        "recording_only_response": False,
        "result": result,
    }
    assert native_receipt_is_valid(receipt)
    assert native_receipt_is_valid(receipt, edge=edge)
    assert not native_receipt_is_valid(receipt, edge={**edge, "result": {**result, "decision": "allow"}})
    other_action = {**result, "action": {"event": "PreToolUse", "action_type": "prompt"}}
    assert not native_receipt_is_valid(receipt, edge={**edge, "result": other_action})
    changed_classes = {**result, "prompt_risk_classes": ["local_env_read"]}
    assert not native_receipt_is_valid(receipt, edge={**edge, "result": changed_classes})
    assert not native_receipt_is_valid({**receipt, "prompt_risk_classes": ["guard_bypass_intent"]})


@pytest.mark.parametrize(
    "classes",
    (
        [],
        ["local_env_read", "local_env_read"],
        ["guard_bypass_intent", "local_env_read"],
        ["unexpected_class"],
        ["local_env_read"] * 7,
    ),
)
def test_prompt_risk_classes_reject_unknown_duplicate_or_unbounded_values(classes: list[str]) -> None:
    receipt = _receipt(event_name="UserPromptSubmit", model_output_action="not_applicable", prompt_risk_classes=classes)
    assert not native_receipt_is_valid(receipt)
    tool = _receipt(event_name="PreToolUse", prompt_risk_classes=["local_env_read"])
    assert not native_receipt_is_valid(tool)


def _receipt_row_count(store: GuardStore) -> int:
    with store._connect() as connection:
        return connection.execute(
            "select (select count(*) from native_hook_decision_receipts) + "
            "(select count(*) from native_prompt_decision_receipts)"
        ).fetchone()[0]


def test_store_receipt_insert_is_idempotent(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    receipt = _receipt()
    write_native_receipt_fixture(store, receipt)
    write_native_receipt_fixture(store, receipt)
    assert _receipt_row_count(store) == 1


def test_prompt_receipt_persists_without_rewriting_tool_receipt_schema(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    tool = _receipt()
    prompt = _receipt(
        event_name="UserPromptSubmit",
        decision="deny",
        model_output_action="not_applicable",
        policy_action="block",
        reason_code="native_guard_bypass_prompt",
        prompt_risk_classes=["local_env_read", "exfil_intent", "guard_bypass_intent"],
    )
    write_native_receipt_fixture(store, tool)
    write_native_receipt_fixture(store, prompt)
    assert _receipt_row_count(store) == 2
    tool_id, prompt_id = tool["decision_id"], prompt["decision_id"]
    assert isinstance(tool_id, str) and isinstance(prompt_id, str)
    assert store.get_native_decision_receipt(tool_id) == tool
    assert store.get_native_decision_receipt(prompt_id) == prompt
    with store._connect() as connection:
        legacy = connection.execute(
            "select sql from sqlite_schema where type = 'table' and name = 'native_hook_decision_receipts'"
        ).fetchone()[0]
        assert "event_name in ('PreToolUse', 'PostToolUse')" in legacy
        assert connection.execute("select count(*) from schema_migrations where version = 29").fetchone()[0] == 1
        connection.execute(
            "update native_prompt_decision_receipts set prompt_risk_classes_json = ? where decision_id = ?",
            ('["guard_bypass_intent"]', prompt["decision_id"]),
        )
    assert store.get_native_decision_receipt(prompt_id) is None
    assert store.get_native_decision_receipt(tool_id) == tool


def test_existing_tool_receipt_schema_gains_prompt_storage_additively(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    with sqlite3.connect(guard_home / "guard.db") as connection:
        connection.execute(native_decision_receipt_schema_statement())
        connection.execute("create table schema_migrations (version integer primary key, applied_at text not null)")
        connection.execute("insert into schema_migrations values (26, '2026-01-01T00:00:00Z')")
    store = GuardStore(guard_home, prime_policy_integrity=False)
    existing = _receipt()
    prompt = _receipt(
        event_name="UserPromptSubmit",
        decision="deny",
        model_output_action="not_applicable",
        policy_action="block",
        reason_code="native_guard_bypass_prompt",
    )
    write_native_receipt_fixture(store, existing)
    write_native_receipt_fixture(store, prompt)
    existing_id, prompt_id = existing["decision_id"], prompt["decision_id"]
    assert isinstance(existing_id, str) and isinstance(prompt_id, str)
    assert store.get_native_decision_receipt(existing_id) == existing
    assert store.get_native_decision_receipt(prompt_id) == prompt
    with store._connect() as connection:
        legacy = connection.execute(
            "select sql from sqlite_schema where type = 'table' and name = 'native_hook_decision_receipts'"
        ).fetchone()[0]
        assert "event_name in ('PreToolUse', 'PostToolUse')" in legacy
        assert connection.execute("select count(*) from schema_migrations where version = 29").fetchone()[0] == 1


def test_store_initializes_receipt_schema_marker_and_recorded_at_index(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    with store._connect() as connection:
        table_row = connection.execute(
            "select 1 from sqlite_schema where type = 'table' and name = 'native_hook_decision_receipts'"
        ).fetchone()
        assert table_row is not None and table_row[0] == 1
        migration_row = connection.execute("select 1 from schema_migrations where version = 26").fetchone()
        assert migration_row is not None and migration_row[0] == 1
        indexes = {str(row[1]) for row in connection.execute("pragma index_list(native_hook_decision_receipts)")}
    assert "idx_native_hook_decision_receipts_recorded_at" in indexes


def test_post_tool_edge_decoder_requires_a_receipt() -> None:
    # Whether the receipt records this result is the edge's own check now.
    result = {
        "decision": "allow",
        "model_output_action": "allow_original",
        "notice": "none",
        "reason_code": "native_clean_output",
        "policy_action": "allow",
        "observed_policy_action": None,
        "reviewed_output_sha256": None,
        "observe_mode": False,
    }
    edge = {
        "schema": "guard-hook-edge-result.v2",
        "authority": "rust",
        "harness": "claude-code",
        "event_name": "PostToolUse",
        "payload_kind": "inline",
        "requires_approval": False,
        "recording_only_response": False,
        "result": result,
        "receipt": _receipt(),
    }
    assert response_from_payload(edge) is not None

    missing_receipt = dict(edge)
    del missing_receipt["receipt"]
    assert response_from_payload(missing_receipt) is None
