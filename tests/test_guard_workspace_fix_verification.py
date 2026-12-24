"""Verify applied dependency fixes against the newest assessed run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard import native_runner_authority as runner_authority
from codex_plugin_scanner.guard import workspace_assessment_fix_proposals as fixes
from codex_plugin_scanner.guard import workspace_assessment_store as assessments
from tests.workspace_fix_support import (
    COMPLETE_SUPPLY_CHAIN,
    KEYS,
    NOW,
    T0,
    assess,
    digest,
    finding,
    native_binary,  # noqa: F401
)
from tests.workspace_fix_support import (
    prepare_fixture as _prepare,
)
from tests.workspace_fix_support import (
    prepared_fixture as _prepared,
)

pytestmark = pytest.mark.usefixtures("native_binary")


def _applied(tmp_path: Path):
    store, _root, _manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    fixes.apply(store, proposal["proposal_id"], now_ms=NOW)
    # The queued fix_verification run is the one a worker would pick up next.
    return store, proposal["proposal_id"]


def _state(store, proposal_id: str) -> str:
    [listed] = [p for p in fixes.list_proposals(store, KEYS, now_ms=NOW + 99_000) if p["proposal_id"] == proposal_id]
    return str(listed["state"])


def _verification_run(store, *, snapshot: str, findings, coverage=None) -> None:
    claimed = assessments.claim_next(store, owner="verify", now_ms=NOW + 1_000)
    assert claimed is not None and claimed.trigger_kind == "fix_verification"
    outcome = assessments.RunOutcome(
        state="partial",
        snapshot_digest=digest(snapshot),
        coverage=COMPLETE_SUPPLY_CHAIN if coverage is None else coverage,
        findings=findings,
    )
    assert assessments.finish(store, claimed, outcome, now_ms=NOW + 2_000)


def test_a_complete_supply_chain_run_without_the_finding_marks_it_fixed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, proposal_id = _applied(tmp_path)
    assert _state(store, proposal_id) == "applied"

    # detector_not_run:secrets is in COMPLETE_SUPPLY_CHAIN and must not block.
    _verification_run(store, snapshot="after", findings=[])
    if fixes._native_verification_available():

        def refuse_legacy(*_args: object, **_kwargs: object) -> bool:
            raise AssertionError("current runtime verification must stay inside the native store")

        monkeypatch.setattr(fixes, "_settle_against_newest", refuse_legacy)

    assert _state(store, proposal_id) == "verified_fixed"
    [listed] = fixes.list_proposals(store, KEYS, now_ms=NOW + 99_000)
    assert listed["verification_run_id"] and listed["verified_at_ms"] == NOW + 99_000
    assert listed["diff"] is None


@pytest.mark.parametrize("cause", ["comparison-budget", "malformed-run"])
def test_native_verification_refusal_leaves_the_stored_proposal_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cause: str
) -> None:
    if not fixes._native_verification_available():
        pytest.skip("requires the current native verification store")
    store, proposal_id = _applied(tmp_path)
    _verification_run(store, snapshot="after", findings=[])
    run = assessments.latest_assessed_run(store, KEYS)
    assert run is not None
    run_id = run["run_id"]
    # Seed synthetic historical stored inputs, not a new assessment scanner
    # result. Everything stays under the existing storage and wire limits.
    with store._connect() as connection:
        if cause == "comparison-budget":
            old_ids = [f"old-{index:04d}-" + "x" * 24 for index in range(400)]
            new_ids = [f"new-{index:04d}-" + "x" * 24 for index in range(60)]
            findings = [
                finding(finding_id=f"{index:032x}", package_version="1.2.9", advisory_ids=new_ids, rule_ids=[])
                for index in range(60)
            ]
            # 400*60*60 ID comparisons over 33-byte strings exceed the native
            # work cap, but the stored JSON columns are below their byte limits.
            connection.execute(
                "update workspace_fix_proposals set advisory_ids_json = ? where proposal_id = ?",
                (json.dumps(old_ids), proposal_id),
            )
            connection.execute(
                "update workspace_assessment_runs set findings_json = ? where run_id = ?",
                (json.dumps(findings), run_id),
            )
        else:
            # The old Python full-row decoder rejected a fractional generation;
            # current refusal leaves the proposal unsettled and readable.
            connection.execute(
                "update workspace_assessment_runs set dirty_generation = 0.5 where run_id = ?", (run_id,)
            )
    args = {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key}
    before = store._native_store_call("get_workspace_fix_proposal", {"proposal_id": proposal_id})
    assert before["state"] == "applied" and before["verification_run_id"] is None
    assert store._native_store_call("workspace_fix_verification_pending", args) is True
    assert store._native_store_call("verify_workspace_fix_proposals", {**args, "now_ms": NOW + 99_000}) is False

    real_call = store._native_store_call
    calls: list[str] = []

    def call(method: str, arguments: dict[str, object], **kwargs: Any) -> Any:
        calls.append(method)
        return real_call(method, arguments, **kwargs)

    def refuse_legacy(*_args: object, **_kwargs: object) -> bool:
        raise AssertionError("native verification refusal must not replay the older verifier")

    monkeypatch.setattr(store, "_native_store_call", call)
    monkeypatch.setattr(fixes, "_settle_against_newest", refuse_legacy)
    [listed] = fixes.list_proposals(store, KEYS, now_ms=NOW + 99_000)
    assert listed["state"] == "applied"
    assert listed["verification_run_id"] is None and listed["verified_at_ms"] is None
    assert calls == [
        "workspace_fix_verification_pending",
        "verify_workspace_fix_proposals",
        "list_workspace_fix_proposals",
    ]
    assert real_call("get_workspace_fix_proposal", {"proposal_id": proposal_id}) == before

    # Restoring the valid, small input permits a real current settlement.
    with store._connect() as connection:
        connection.execute(
            "update workspace_assessment_runs set findings_json = '[]', dirty_generation = ? where run_id = ?",
            (run["dirty_generation"], run_id),
        )
    assert real_call("verify_workspace_fix_proposals", {**args, "now_ms": NOW + 99_000}) is True
    after = real_call("get_workspace_fix_proposal", {"proposal_id": proposal_id})
    assert after["state"] == "verified_fixed" and after["verification_run_id"] == run_id


def test_a_run_that_finishes_during_verification_decides_instead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, proposal_id = _applied(tmp_path)
    _verification_run(store, snapshot="after", findings=[])
    real = runner_authority.native_runner_authority
    calls: list[str] = []

    def racing(kind: str, args: dict[str, object]) -> dict[str, object]:
        calls.append(kind)
        if len(calls) > 1:
            return real(kind, args)
        # A newer run still sees the finding while the resident answers for
        # the older one.
        assess(store, snapshot="later", at=NOW + 5_000)
        return {"updates": [{"proposal_id": proposal_id, "state": "verified_fixed"}]}

    # The three-call path remains the prior-runtime compatibility contract.
    # The current store operation settles inside a single write transaction.
    monkeypatch.setattr(fixes, "_native_verification_available", lambda: False)
    monkeypatch.setattr(runner_authority, "native_runner_authority", racing)

    assert _state(store, proposal_id) == "still_present"
    assert calls == ["workspace_fix_verify", "workspace_fix_verify"]


def test_a_complete_run_that_still_has_the_finding_marks_it_still_present(tmp_path: Path) -> None:
    store, proposal_id = _applied(tmp_path)
    _verification_run(store, snapshot="after", findings=[finding()])
    assert _state(store, proposal_id) == "still_present"


@pytest.mark.parametrize(
    "coverage",
    [
        {"reasons": ["supply_chain_incomplete"], "detectors": {"supply_chain": "incomplete"}},
        {"reasons": ["finding_cap"], "detectors": {"supply_chain": "complete"}},
        {"reasons": ["lockfile_warnings"], "detectors": {"supply_chain": "complete"}},
        {"reasons": ["snapshot_truncated"], "detectors": {"supply_chain": "complete"}},
        {"reasons": [], "detectors": {"supply_chain": "no_inputs"}},
        {"reasons": [], "detectors": {}},
        {},
    ],
)
def test_partial_coverage_never_marks_a_fix_verified(tmp_path: Path, coverage: dict[str, object]) -> None:
    store, proposal_id = _applied(tmp_path)
    _verification_run(store, snapshot="after", findings=[], coverage=coverage)
    assert _state(store, proposal_id) == "applied"


def test_an_unchecked_lockfile_from_another_ecosystem_does_not_block_verification(tmp_path: Path) -> None:
    # Every file was read; a pubspec.lock beside package.json cannot hide an npm finding.
    coverage = {**COMPLETE_SUPPLY_CHAIN, "reasons": ["snapshot_unsupported_dependency_input"]}
    store, proposal_id = _applied(tmp_path)
    _verification_run(store, snapshot="after", findings=[], coverage=coverage)
    assert _state(store, proposal_id) == "verified_fixed"


def test_a_dependency_file_below_audit_discovery_does_not_block_verification(tmp_path: Path) -> None:
    # The deep file was never audited, before or after the fix, so it cannot hide this finding.
    coverage = {**COMPLETE_SUPPLY_CHAIN, "reasons": ["snapshot_undiscovered_dependency_input"]}
    store, proposal_id = _applied(tmp_path)
    _verification_run(store, snapshot="after", findings=[], coverage=coverage)
    assert _state(store, proposal_id) == "verified_fixed"


def test_a_run_on_the_same_snapshot_does_not_count(tmp_path: Path) -> None:
    store, proposal_id = _applied(tmp_path)
    _verification_run(store, snapshot="before", findings=[])
    assert _state(store, proposal_id) == "applied"


def test_a_run_that_started_before_the_apply_does_not_count(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    assess(store, snapshot="raced", at=T0 + 500, findings=[])
    fixes.apply(store, proposal["proposal_id"], now_ms=T0 + 5_000)
    assert _state(store, proposal["proposal_id"]) == "applied"


def test_a_run_that_started_in_the_same_millisecond_as_the_apply_does_not_count(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    assess(store, snapshot="same-ms", at=T0 + 5_000, findings=[])
    fixes.apply(store, proposal["proposal_id"], now_ms=T0 + 5_000)
    assert _state(store, proposal["proposal_id"]) == "applied"


def test_a_package_still_vulnerable_after_the_edit_is_still_present_despite_a_new_finding_id(tmp_path: Path) -> None:
    store, proposal_id = _applied(tmp_path)
    # The finding id hashes the resolved version, so the id changes after the edit.
    _verification_run(
        store,
        snapshot="after",
        findings=[finding(finding_id="1" * 32, package_version="1.2.9", rule_ids=["known-malicious"])],
    )
    assert _state(store, proposal_id) == "still_present"


def test_a_package_still_below_the_fix_version_is_still_present_even_with_other_ids(tmp_path: Path) -> None:
    store, proposal_id = _applied(tmp_path)
    _verification_run(
        store,
        snapshot="after",
        findings=[finding(finding_id="2" * 32, package_version="1.2.3", rule_ids=["other"], advisory_ids=["X"])],
    )
    assert _state(store, proposal_id) == "still_present"


def test_unrelated_findings_do_not_block_a_verified_fix(tmp_path: Path) -> None:
    store, proposal_id = _applied(tmp_path)
    _verification_run(
        store,
        snapshot="after",
        findings=[
            finding(finding_id="3" * 32, package_name="other", rule_ids=["known-malicious"]),
            finding(finding_id="4" * 32, ecosystem="pypi", rule_ids=["known-malicious"]),
            finding(finding_id="5" * 32, package_version="1.3.0", rule_ids=["new-rule"], advisory_ids=["Y"]),
        ],
    )
    assert _state(store, proposal_id) == "verified_fixed"
