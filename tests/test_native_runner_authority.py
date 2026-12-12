"""Transport contract and recorded parity for the native runner-authority owner.

The vectors in ``fixtures/runner_authority/vectors.json`` were recorded from the
retired Python ``guard run`` authority helpers before they were deleted; the same
file is replayed by the Rust unit tests, so a divergence here means the resident
changed behaviour.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_resident_decision as resident
from codex_plugin_scanner.guard import native_runner_authority as module
from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityError, native_runner_authority
from codex_plugin_scanner.guard.runtime import guard_run_receipts as guard_run_receipts
from codex_plugin_scanner.guard.runtime import runner_native_authority as authority
from codex_plugin_scanner.guard.store import GuardStore

_VECTORS = Path(__file__).parent / "fixtures" / "runner_authority" / "vectors.json"


def _vectors() -> list[dict[str, Any]]:
    document = json.loads(_VECTORS.read_text(encoding="utf-8"))
    assert document["version"] == 1
    return document["vectors"]


def _replay(vector: dict[str, Any]) -> None:
    """Replay through the typed adapters so the slim projections are held to the recorded Python."""

    kind, args, expected = vector["kind"], vector["args"], vector["expected"]
    base = vector.get("merge_base") or {}
    if kind == "apply_detector_result":
        # A vector may record no artifacts at all; then the merge base omits the key.
        assert base.get("artifacts") == args["artifacts"] and base["blocked"] == args["blocked"]
        assert authority.with_recorded_detector_result(base, args["detector"]) == expected
    elif kind == "preclaim_failure":
        assert base.get("artifacts") == args["artifacts"]
        evaluation, evidence = authority.with_preclaim_failure(
            base, affected_artifact_ids=set(args["affected_artifact_ids"]), reason_code=args["reason_code"]
        )
        assert (evaluation, evidence) == (expected["evaluation"], expected["receipt_evidence"])
    elif kind == "claim_context_failure":
        assert base.get("artifacts") == args["artifacts"]
        evaluation, evidence = authority.with_claim_context_failure(
            base, claimed_artifact_ids=set(args["claimed_artifact_ids"])
        )
        assert (evaluation, evidence) == (expected["evaluation"], expected["receipt_evidence"])
    elif kind == "authority_gate":
        error = authority.authority_error(args["evaluation"], require_launch_permitted=args["require_launch_permitted"])
        assert {"authority_error": error} == expected
    elif kind == "request_overrides" and args["mode"] == "interactive":
        overrides, labels = authority.interactive_request_overrides({"artifacts": args["artifacts"]})
        assert {"overrides": overrides, "labels": labels} == expected
    elif kind == "authority_signature_pair":
        a, b = (native_runner_authority("authority_signature", args[side])["signature"] for side in ("a", "b"))
        assert (a is None, b is None) == (expected["a_null"], expected["b_null"])
        assert (a is not None and a == b) == expected["equal"]
    else:
        assert native_runner_authority(kind, args) == expected


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_recorded_python_vectors_match_the_resident(tmp_path: Path) -> None:
    vectors = _vectors()
    assert len(vectors) > 200
    mismatches = []
    for vector in vectors:
        try:
            _replay(vector)
        except AssertionError:
            mismatches.append(f"{vector['kind']} / {vector['name']}")
    assert mismatches == []


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_unknown_kind_and_malformed_args_fail_closed() -> None:
    with pytest.raises(NativeRunnerAuthorityError, match="unknown_kind"):
        native_runner_authority("not_a_kind", {})
    with pytest.raises(NativeRunnerAuthorityError, match="invalid"):
        native_runner_authority("detector_composition", {})
    with pytest.raises(NativeRunnerAuthorityError, match="invalid"):
        native_runner_authority("preclaim_failure", {"artifacts": [], "affected_artifact_ids": [], "reason_code": "x"})


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_adapters_present_resident_answers() -> None:
    evaluation = {
        "blocked": False,
        "artifacts": [],
        "runtime_detector_composition": {"action": "review", "reason": "why", "downgraded": False, "upgraded": False},
        "runtime_detector_signals_v2": [],
        "runtime_detector_telemetry": [{"detector_id": "d", "elapsed_ms": 9, "categories": ["b", "a", "a"]}],
    }
    result = authority.detector_authority(evaluation)
    assert result.action == "review"
    assert result.nonterminal_evidence is not None
    assert result.nonterminal_evidence["reason_code"] == "runtime_detector_review"
    assert result.context is not None
    assert result.context["telemetry"] == [{"detector_id": "d", "categories": ["a", "b"]}]
    assert authority.claim_partition([]) == ({}, {}, {})
    assert authority.exact_request_overrides({}) == {}


def _force_available(monkeypatch: pytest.MonkeyPatch, *, keep_health: bool = False) -> None:
    class Features:
        features = frozenset({module._FEATURE, resident._RESIDENT_PROTOCOL_FEATURE})

    class Identity:
        path = "/bin/true"
        sha256 = "0" * 64

    class Status:
        mode = "force"
        available = True
        compatible = True
        identity = Identity()
        capabilities = Features()

    monkeypatch.setattr(module, "_native_runtime_status_memo", lambda: Status())
    monkeypatch.setattr(resident, "ensure_resident_prerequisite", lambda _home: True)
    monkeypatch.setattr(resident, "native_resident_client_ready", lambda *_a, **_k: True)
    if not keep_health:
        monkeypatch.setattr(resident, "native_record_resident_failure", lambda *a, **k: None)


def _call(tmp_path: Path) -> dict[str, Any]:
    return native_runner_authority("detector_composition", {"signals": []}, tmp_path)


@pytest.mark.parametrize("current", [False, True])
@pytest.mark.parametrize(
    ("kind", "op"),
    [
        ("codex_hook_owners", "binds"),
        ("transition_files", "publication_observe"),
        ("transition_files", "publication_apply"),
    ],
)
def test_hook_host_platform_is_sent_only_to_older_peers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, current: bool, kind: str, op: str
) -> None:
    features = {module._HOOK_HOST_SYNTAX_FEATURE} if current else set()
    status = SimpleNamespace(capabilities=SimpleNamespace(features=features))
    monkeypatch.setattr(module, "_native_runtime_status_memo", lambda: status)
    requests: list[dict[str, Any]] = []

    def call(_contract: object, request: dict[str, Any], **_kwargs: Any) -> SimpleNamespace:
        requests.append(request["args"])
        return SimpleNamespace(payload=dict)

    monkeypatch.setattr(module, "bound_resident_call", call)
    native_runner_authority(kind, {"op": op, "long_paths": {}}, tmp_path)
    if current or op == "publication_apply":
        assert "windows" not in requests[0]
    else:
        assert requests[0]["windows"] is (os.name == "nt")
    native_runner_authority(kind, {"op": op, "windows": os.name != "nt"}, tmp_path)
    assert requests[1]["windows"] is (os.name != "nt")


def test_unavailable_native_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class Status:
        mode = "off"
        available = False
        compatible = False
        identity = None
        capabilities = None

    monkeypatch.setattr(module, "_native_runtime_status_memo", lambda: Status())
    with pytest.raises(NativeRunnerAuthorityError, match="unavailable"):
        _call(tmp_path)


def test_missing_feature_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class Features:
        features = frozenset({resident._RESIDENT_PROTOCOL_FEATURE})

    class Identity:
        path = "/bin/true"
        sha256 = "0" * 64

    class Status:
        mode = "force"
        available = True
        compatible = True
        identity = Identity()
        capabilities = Features()

    monkeypatch.setattr(module, "_native_runtime_status_memo", lambda: Status())
    with pytest.raises(NativeRunnerAuthorityError, match="unavailable"):
        _call(tmp_path)


def test_mismatched_binding_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _force_available(monkeypatch)
    monkeypatch.setattr(
        resident,
        "native_resident_client_request",
        lambda **_: (
            b'{"schema":"guard-runner-authority-result.v1","request_id":"x","request_sha256":"y",'
            b'"status":"ok","code":"ok","payload":{"blocks":false}}'
        ),
    )
    with pytest.raises(NativeRunnerAuthorityError):
        _call(tmp_path)


def test_malformed_or_absent_reply_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _force_available(monkeypatch)
    for reply in (None, b"not json", b"[]", b"{}", b'{"status":"error"}'):
        monkeypatch.setattr(resident, "native_resident_client_request", lambda reply=reply, **_: reply)
        with pytest.raises(NativeRunnerAuthorityError):
            _call(tmp_path)


def test_bound_refusals_never_open_the_availability_circuit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A resident that answers a bad request is healthy; only outages count toward the circuit."""

    from codex_plugin_scanner.guard.native_runtime_resilience import native_runtime_health_snapshot

    _force_available(monkeypatch, keep_health=True)

    def refuse(*, payload: bytes, **_: object) -> bytes:
        request = json.loads(payload)["request"]
        return json.dumps(
            {
                "schema": module._RESULT_SCHEMA,
                "request_id": request["request_id"],
                "request_sha256": resident._canonical_request_sha256(request),
                "status": "error",
                "code": "native_runner_authority_invalid",
            }
        ).encode()

    monkeypatch.setattr(resident, "native_resident_client_request", refuse)
    for _ in range(5):
        with pytest.raises(module.NativeRunnerAuthorityRefusalError, match="invalid"):
            _call(tmp_path)
    assert not native_runtime_health_snapshot("0" * 64, tmp_path).circuit_open


def test_timeout_seconds_widens_the_bounded_deadline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _force_available(monkeypatch)
    budgets: list[int] = []
    deadlines: list[float] = []

    def capture(*, payload: bytes, deadline_monotonic: float, **_: object) -> bytes:
        envelope = json.loads(payload)
        budgets.append(envelope["deadline_budget_ms"])
        deadlines.append(deadline_monotonic - time.monotonic())
        request = envelope["request"]
        return json.dumps(
            {
                "schema": module._RESULT_SCHEMA,
                "request_id": request["request_id"],
                "request_sha256": resident._canonical_request_sha256(request),
                "status": "ok",
                "code": "ok",
                "payload": {},
            }
        ).encode()

    monkeypatch.setattr(resident, "native_resident_client_request", capture)
    assert native_runner_authority("detector_composition", {"signals": []}, tmp_path) == {}
    assert native_runner_authority("detector_composition", {"signals": []}, tmp_path, timeout_seconds=8.0) == {}
    assert budgets == [5000, 8000]
    assert deadlines[1] > deadlines[0]
    native_runner_authority("detector_composition", {"signals": []}, tmp_path, timeout_seconds=20.0)
    assert budgets[-1] == 20_000
    assert deadlines[-1] > 9.0
    native_runner_authority("detector_composition", {"signals": []}, tmp_path, timeout_seconds=600.0)
    assert budgets[-1] == module._MAX_BUDGET_MS


def test_oversized_request_is_refused_before_the_resident(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _force_available(monkeypatch)

    def never(**_kwargs: object) -> bytes:
        raise AssertionError("resident must not be asked")

    monkeypatch.setattr(resident, "native_resident_client_request", never)
    with pytest.raises(module.NativeRunnerAuthorityRefusalError, match="too_large"):
        native_runner_authority("detector_composition", {"signals": ["x" * (5 * 1024 * 1024)]}, tmp_path)


def test_adapter_rejects_an_answer_of_the_wrong_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(authority, "native_runner_authority", lambda *_a, **_k: {"authority_error": 5})
    with pytest.raises(NativeRunnerAuthorityError, match="result_invalid"):
        authority.authority_error({}, require_launch_permitted=False)


def _bulk_artifacts(count: int, *, padding: int, key: str) -> tuple[list[dict[str, Any]], set[str]]:
    vector = next(item for item in _vectors() if item["kind"] == "preclaim_failure")
    template = vector["merge_base"]["artifacts"][0]
    artifacts = []
    for index in range(count):
        artifact = json.loads(json.dumps(template))
        artifact["artifact_id"] = f"codex:project:bulk-{index}"
        artifact[key] = "x" * padding
        artifacts.append(artifact)
    return artifacts, {item["artifact_id"] for item in artifacts}


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_large_evaluation_fits_without_raising_the_caps() -> None:
    # 8 MiB of artifact payload the owner never reads: only the authority
    # projection crosses the transport, so no cap is hit and nothing is dropped.
    artifacts, ids = _bulk_artifacts(40, padding=200 * 1024, key="description")
    evaluation = {"artifacts": artifacts, "blocked": False}
    result, evidence = authority.with_preclaim_failure(
        evaluation, affected_artifact_ids=ids, reason_code="approval_reuse_claim_failed"
    )
    assert evidence["reason_code"] == "approval_reuse_claim_failed"
    assert result["blocked"] is True
    assert [item["artifact_id"] for item in result["artifacts"]] == [item["artifact_id"] for item in artifacts]
    assert all(item["description"] == "x" * (200 * 1024) for item in result["artifacts"])
    assert all(item["approval_reuse_status"] == "rejected" for item in result["artifacts"])
    assert authority.authority_error(result, require_launch_permitted=False) == authority.authority_error(
        {**result, "artifacts": [{**item, "description": None} for item in result["artifacts"]]},
        require_launch_permitted=False,
    )


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_chunked_patches_land_on_the_right_artifact(monkeypatch: pytest.MonkeyPatch) -> None:
    # Authority-relevant padding (scanner_evidence) forces several chunks.
    artifacts, ids = _bulk_artifacts(24, padding=0, key="unused")
    for index, artifact in enumerate(artifacts):
        artifact["scanner_evidence"] = [{"source": "pad", "reason_code": f"r{index}", "pad": "y" * (100 * 1024)}]
    calls: list[str] = []
    real = authority.native_runner_authority
    monkeypatch.setattr(authority, "native_runner_authority", lambda kind, args: calls.append(kind) or real(kind, args))
    result, _ = authority.with_preclaim_failure(
        {"artifacts": artifacts, "blocked": False},
        affected_artifact_ids=ids - {"codex:project:bulk-3"},
        reason_code="approval_reuse_claim_failed",
    )
    assert len(calls) > 1
    for index, artifact in enumerate(artifacts):
        alone, _ = authority.with_preclaim_failure(
            {"artifacts": [artifact], "blocked": False},
            affected_artifact_ids=ids - {"codex:project:bulk-3"},
            reason_code="approval_reuse_claim_failed",
        )
        assert result["artifacts"][index] == alone["artifacts"][0]
    assert "approval_reuse_status" not in result["artifacts"][3]


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_overflow_fails_closed_and_never_permits() -> None:
    artifacts, ids = _bulk_artifacts(1, padding=0, key="unused")
    artifacts[0]["scanner_evidence"] = [{"source": "pad", "reason_code": "r", "pad": "z" * (5 * 1024 * 1024)}]
    evaluation = {"artifacts": artifacts, "blocked": False}
    with pytest.raises(NativeRunnerAuthorityError):
        authority.authority_error(evaluation, require_launch_permitted=True)
    with pytest.raises(NativeRunnerAuthorityError):
        authority.with_preclaim_failure(
            evaluation, affected_artifact_ids=ids, reason_code="approval_reuse_claim_failed"
        )


def test_patch_merge_rejects_out_of_range_or_non_mapping_targets() -> None:
    for patches in ([{"index": 5, "set": {}}], [{"index": 0, "set": []}], [{"index": "0", "set": {}}]):
        with pytest.raises(NativeRunnerAuthorityError, match="result_invalid"):
            authority._with_set({"artifacts": [{"artifact_id": "a"}]}, {"artifact_patches": patches})
    with pytest.raises(NativeRunnerAuthorityError, match="result_invalid"):
        authority._with_set({"artifacts": ["not-a-mapping"]}, {"artifact_patches": [{"index": 0, "set": {}}]})


_EVIDENCE = {"source": "approval_reuse", "status": "rejected", "reason_code": "x", "reason": "r"}


def _seed_receipts(store: GuardStore, rows: list[tuple[str, str]]) -> None:
    with store._connect() as connection:
        connection.executemany(
            """
            insert into runtime_receipts (
              receipt_id, harness, artifact_id, artifact_hash, policy_decision,
              changed_capabilities_json, provenance_summary, scanner_evidence_json, timestamp
            ) values (?, 'codex', ?, 'h', 'allow', '[]', 'p', ?, '2026-01-01T00:00:00Z')
            """,
            [(f"r{index}", artifact_id, evidence) for index, (artifact_id, evidence) in enumerate(rows)],
        )


def _append(store: GuardStore) -> None:
    guard_run_receipts._append_authority_evidence_to_receipts(
        store,
        after_rowid=0,
        evaluation={"artifacts": [{"artifact_id": "wanted"}]},
        evidence=_EVIDENCE,
        approval_source="approval-gate",
        source_actions=frozenset({"allow"}),
    )


def test_receipt_projection_skips_unrelated_rows(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _seed_receipts(store, [("other", "[]")] * 1200 + [("wanted", "[]")] * 2 + [("other", "[]")] * 600)
    _append(store)
    with store._connect() as connection:
        rows = connection.execute(
            "select artifact_id, scanner_evidence_json, approval_source from runtime_receipts"
        ).fetchall()
    changed = [row for row in rows if row["scanner_evidence_json"] != "[]"]
    assert [row["artifact_id"] for row in changed] == ["wanted", "wanted"]
    assert all(row["approval_source"] == "approval-gate" for row in changed)
    assert json.loads(changed[0]["scanner_evidence_json"]) == [_EVIDENCE]


def test_receipt_projection_writes_python_compatible_json(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    _seed_receipts(store, [("wanted", "[]")])
    _append(store)
    with store._connect() as connection:
        stored = connection.execute("select scanner_evidence_json from runtime_receipts").fetchone()[0]
    assert stored == json.dumps([_EVIDENCE], sort_keys=True)


def test_receipt_cursor_is_zero_on_an_empty_store_then_the_latest_rowid(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    assert guard_run_receipts._receipt_rowid_cursor(store) == 0
    _seed_receipts(store, [("wanted", "[]")] * 3)
    assert guard_run_receipts._receipt_rowid_cursor(store) == 3
    _append_after(store, 3)
    with store._connect() as connection:
        untouched = connection.execute("select count(*) from runtime_receipts where scanner_evidence_json = '[]'")
        assert untouched.fetchone()[0] == 3


def _append_after(store: GuardStore, after_rowid: int) -> None:
    guard_run_receipts._append_authority_evidence_to_receipts(
        store,
        after_rowid=after_rowid,
        evaluation={"artifacts": [{"artifact_id": "wanted"}]},
        evidence=_EVIDENCE,
        approval_source="approval-gate",
        source_actions=frozenset({"allow"}),
    )


@pytest.mark.usefixtures("native_approval_reuse_runtime")
def test_receipt_projection_batches_under_the_envelope_cap(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard-home")
    padded = json.dumps([{"source": "pad", "reason_code": "p", "pad": "q" * (150 * 1024)}])
    # 40 related rows (6 MiB) among unrelated ones: one request could not carry them.
    _seed_receipts(store, [("other", padded), ("wanted", padded)] * 40)
    _append(store)
    with store._connect() as connection:
        rows = connection.execute("select artifact_id, scanner_evidence_json from runtime_receipts").fetchall()
    assert len(rows) == 80
    for row in rows:
        evidence = json.loads(row["scanner_evidence_json"])
        assert (evidence[-1] == _EVIDENCE) == (row["artifact_id"] == "wanted")


def test_prerequisite_setup_does_not_shorten_the_resident_s_window(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Provisioning runs before the transport clock, as it did before the shared helper."""

    class _Clock:
        def __init__(self) -> None:
            self.now = 1_000.0

        def monotonic(self) -> float:
            return self.now

    clock = _Clock()
    _force_available(monkeypatch)
    monkeypatch.setattr(resident, "time", clock)

    def slow_prerequisite(_home: object) -> bool:
        clock.now += 0.75
        return True

    monkeypatch.setattr(resident, "ensure_resident_prerequisite", slow_prerequisite)
    allowances: list[float] = []
    budgets: list[int] = []

    def capture(*, payload: bytes, deadline_monotonic: float, **_: object) -> bytes:
        envelope = json.loads(payload)
        budgets.append(envelope["deadline_budget_ms"])
        allowances.append(deadline_monotonic - clock.now)
        request = envelope["request"]
        return json.dumps(
            {
                "schema": module._RESULT_SCHEMA,
                "request_id": request["request_id"],
                "request_sha256": resident._canonical_request_sha256(request),
                "status": "ok",
                "code": "ok",
                "payload": {},
            }
        ).encode()

    monkeypatch.setattr(resident, "native_resident_client_request", capture)
    assert native_runner_authority("detector_composition", {"signals": []}, tmp_path) == {}
    assert budgets == [5000]
    assert allowances == [5.0]
