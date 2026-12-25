"""Shared fixtures for the workspace fix proposal tests."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner.guard import workspace_assessment_fix_proposals as fixes
from codex_plugin_scanner.guard import workspace_assessment_store as assessments
from codex_plugin_scanner.guard.store import GuardStore


def admit_worktree(
    store: GuardStore, keys: assessments.WorktreeKeys, *, root: str, now_ms: int, resume: bool = True
) -> bool:
    """Admit a worktree; ``resume`` also unpauses one admitted before.

    Without ``resume`` an already admitted worktree is left exactly as it is and
    the call returns False, so an automatic admission never undoes a pause.
    """

    conflict = "update set private_root = excluded.private_root, paused = 0" if resume else "nothing"
    with store._connect() as connection:
        cursor = connection.execute(
            f"""
            insert into workspace_assessment_state (codebase_key, worktree_key, private_root, admitted_at_ms)
            values (?, ?, ?, ?)
            on conflict(codebase_key, worktree_key) do {conflict}
            """,
            (keys.codebase_key, keys.worktree_key, root, now_ms),
        )
        return cursor.rowcount == 1


@pytest.fixture
def native_binary() -> None:
    """Fix planning and applying run in the compiled runtime, so these tests need it."""

    if not Path(os.environ.get("HOL_GUARD_NATIVE_BINARY") or "").is_file():
        pytest.skip("needs HOL_GUARD_NATIVE_BINARY for the compiled runtime")


DETECTORS = "d" * 64
T0 = 1_000_000_000
FINDING_ID = "f" * 32

# Quoted braces, an escaped quote, nested arrays and a nested object that reuses
# the package name all sit before and around the real declarations.
MANIFEST = """{
    "name": "demo \\"quoted\\" {app}",
    "version": "1.0.0",
    "scripts": {"echo": "echo \\"}\\" && true", "lint": "x"},
    "files": ["a", "b"],
    "config": {"n": [1, 2.5e3, null, true, {"minimist": "^1.2.0"}]},
    "dependencies": {
        "other": "^1.2.0",
        "minimist": "^1.2.0"
    },
    "devDependencies": {"minimist": "~1.2.0"}
}"""
FIXED_MANIFEST = MANIFEST.replace('"minimist": "^1.2.0"\n    },', '"minimist": "^1.2.9"\n    },').replace(
    '{"minimist": "~1.2.0"}', '{"minimist": "~1.2.9"}'
)

COMPLETE_SUPPLY_CHAIN = {
    "status": "partial",
    # The secrets detector does not exist yet, so every real run lists this.
    "reasons": ["detector_not_run:secrets"],
    "detectors": {"supply_chain": "complete", "secrets": "not_run"},
}


def digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


KEYS = assessments.WorktreeKeys(digest("codebase"), digest("worktree"))


def finding(**overrides: object) -> dict[str, object]:
    return {
        "finding_id": FINDING_ID,
        "source_kind": "supply_chain",
        "ecosystem": "npm",
        "package_name": "minimist",
        "package_version": "1.2.8",
        "fix_version": "1.2.9",
        "rule_ids": ["known-malicious"],
        "advisory_ids": ["GHSA-demo-0001"],
        **overrides,
    }


def write_manifest(directory: Path, text: str = MANIFEST) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "package.json"
    # CRLF and no trailing newline: both must survive an edit byte for byte.
    path.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
    return path


def seeded_store(tmp_path: Path, root: Path) -> GuardStore:
    store = GuardStore(tmp_path / "home")
    admit_worktree(store, KEYS, root=str(root), now_ms=T0)
    return store


def assess(
    store: GuardStore,
    *,
    snapshot: str,
    at: int,
    findings: list[dict[str, object]] | None = None,
    coverage: dict[str, object] | None = None,
) -> str:
    """Run one manual assessment to the end the way the worker would."""

    run_id = assessments.enqueue(store, KEYS, trigger_kind="manual", detector_set_digest=DETECTORS, now_ms=at)
    claimed = assessments.claim_next(store, owner="test", now_ms=at)
    assert claimed is not None and claimed.run_id == run_id
    outcome = assessments.RunOutcome(
        state="partial",
        snapshot_digest=digest(snapshot),
        coverage=coverage if coverage is not None else COMPLETE_SUPPLY_CHAIN,
        findings=[finding()] if findings is None else findings,
    )
    assert assessments.finish(store, claimed, outcome, now_ms=at + 1)
    return str(run_id)


def get_run(store: GuardStore, run_id: str) -> dict[str, object] | None:
    with store._connect() as connection:
        row = connection.execute(
            """
            select run_id, codebase_key, worktree_key, snapshot_digest, kind, trigger_kind, state,
                   dirty_generation, coverage_json, findings_json, error_code,
                   created_at_ms, started_at_ms, finished_at_ms
            from workspace_assessment_runs where run_id = ?
            """,
            (run_id,),
        ).fetchone()
    if row is None:
        return None
    names = (
        "run_id",
        "codebase_key",
        "worktree_key",
        "snapshot_digest",
        "kind",
        "trigger_kind",
        "state",
        "dirty_generation",
        "coverage",
        "findings",
        "error_code",
        "created_at_ms",
        "started_at_ms",
        "finished_at_ms",
    )
    run = dict(zip(names, row, strict=True))
    run["coverage"] = json.loads(str(run["coverage"]))
    run["findings"] = json.loads(str(run["findings"]))
    return run


NOW = T0 + 10_000


def prepared_fixture(tmp_path: Path, *, spec: str | None = None, finding_overrides: dict[str, object] | None = None):
    root = tmp_path / "work"
    text = MANIFEST if spec is None else f'{{"dependencies": {{"minimist": "{spec}"}}}}'
    manifest = write_manifest(root, text)
    store = seeded_store(tmp_path, root)
    assess(store, snapshot="before", at=T0 + 100, findings=[finding(**(finding_overrides or {}))])
    return store, root, manifest


def prepare_fixture(store, **kwargs):
    return fixes.prepare(store, KEYS, FINDING_ID, now_ms=NOW, **kwargs)


def seed_applied_verification_proposal(store: GuardStore, source_run: str) -> str:
    """Create a synthetic applied proposal without editing a manifest."""
    # Seed an already applied proposal through the real prior/current store
    # methods. This fixture isolates verification from platform-specific
    # file replacement; the prepare/apply integration tests retain that check.
    run = store._native_store_call(
        "latest_workspace_assessment_run",
        {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key},
    )
    assert run["run_id"] == source_run
    [proposal] = fixes._store_prepared(
        store,
        KEYS,
        FINDING_ID,
        run,
        [
            {
                "manifest_path": "package.json",
                "base_sha256": "b" * 64,
                "new_sha256": "n" * 64,
                "diff": "synthetic diff",
                "edits": [
                    {
                        "section": "dependencies",
                        "start": 1,
                        "end": 2,
                        "from_spec": "1.2.0",
                        "to_spec": "1.2.9",
                    }
                ],
            }
        ],
        {
            "ecosystem": "npm",
            "package_name": "minimist",
            "fix_version": "1.2.9",
            "advisory_ids": ["GHSA-demo-0001"],
            "rule_ids": ["known-malicious"],
        },
        now_ms=T0 + 200,
    )
    proposal_id = str(proposal["proposal_id"])
    fixes._set_state(store, proposal_id, "applied", now_ms=T0 + 300, applied=True)
    return proposal_id


def assert_current_verification_refusal(
    store: GuardStore, proposal_id: str, *, cause: str, now_ms: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Assert real current refusal is read-only for proposals, then prove settlement."""
    assert fixes._native_verification_available()
    assert cause in {"comparison-budget", "malformed-run"}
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
    assert store._native_store_call("verify_workspace_fix_proposals", {**args, "now_ms": now_ms}) is False

    real_call = store._native_store_call
    calls: list[str] = []

    def call(method: str, arguments: dict[str, object], **kwargs: Any) -> Any:
        calls.append(method)
        return real_call(method, arguments, **kwargs)

    def refuse_legacy(*_args: object, **_kwargs: object) -> bool:
        raise AssertionError("native verification refusal must not replay the older verifier")

    with monkeypatch.context() as patches:
        patches.setattr(store, "_native_store_call", call)
        patches.setattr(fixes, "_settle_against_newest", refuse_legacy)
        [listed] = fixes.list_proposals(store, KEYS, now_ms=now_ms)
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
    assert real_call("verify_workspace_fix_proposals", {**args, "now_ms": now_ms}) is True
    after = real_call("get_workspace_fix_proposal", {"proposal_id": proposal_id})
    assert after["state"] == "verified_fixed" and after["verification_run_id"] == run_id


def assert_current_verification_after_large_history(store: GuardStore, proposal_id: str, *, now_ms: int) -> None:
    """Terminal proposals and old assessed runs do not exhaust eligible work."""
    assert fixes._native_verification_available()
    # Exercise the real daemon-managed schema fast path against an older
    # synthetic store, without deleting any data or old migration records.
    with store._connect() as connection:
        versions = list(connection.execute("select version, applied_at from schema_migrations order by version"))
        connection.execute("drop index workspace_assessment_verify_newest")
        connection.execute("drop index workspace_fix_proposals_verify_eligible")
    assert not store._schema_is_current()
    store = GuardStore(store.guard_home, daemon_managed_schema=True)
    assert store._schema_is_current()
    with store._connect() as connection:
        assert (
            list(connection.execute("select version, applied_at from schema_migrations order by version")) == versions
        )
    run = assessments.latest_assessed_run(store, KEYS)
    assert run is not None
    run_id = run["run_id"]
    with store._connect() as connection:
        # Copy only existing synthetic fixture values into terminal history.
        # All identities are novel, and the historical newest run remains older.
        connection.execute(
            """WITH RECURSIVE ids(i) AS (
                SELECT 0 UNION ALL SELECT i+1 FROM ids WHERE i < 4096
            )
            INSERT INTO workspace_fix_proposals (
                proposal_id, codebase_key, worktree_key, finding_id, ecosystem, package_name, fix_version,
                advisory_ids_json, rule_ids_json, source_run_id, snapshot_digest, manifest_path,
                base_sha256, new_sha256, edits_json, diff_text, state, created_at_ms, updated_at_ms,
                applied_at_ms, verified_at_ms, verification_run_id
            )
            SELECT printf('history-%05d', i), codebase_key, worktree_key, finding_id, ecosystem,
                package_name, fix_version, advisory_ids_json, rule_ids_json, source_run_id,
                snapshot_digest, manifest_path, base_sha256, new_sha256, edits_json, diff_text,
                CASE WHEN i%2=0 THEN 'verified_fixed' ELSE 'rejected' END, created_at_ms,
                updated_at_ms, applied_at_ms, verified_at_ms, verification_run_id
            FROM workspace_fix_proposals, ids WHERE proposal_id = ?""",
            (proposal_id,),
        )
        connection.execute(
            """WITH RECURSIVE ids(i) AS (
                SELECT 0 UNION ALL SELECT i+1 FROM ids WHERE i < 4096
            )
            INSERT INTO workspace_assessment_runs (
                run_id, codebase_key, worktree_key, snapshot_digest, input_manifest_digest,
                detector_set_digest, feed_context_digest, kind, trigger_kind, state, dirty_generation,
                lease_generation, lease_owner, lease_until_ms, coverage_json, findings_json, error_code,
                created_at_ms, triggered_at_ms, started_at_ms, finished_at_ms
            )
            SELECT printf('history-%05d', i), codebase_key, worktree_key, snapshot_digest,
                input_manifest_digest, detector_set_digest, feed_context_digest, kind, trigger_kind,
                state, dirty_generation, lease_generation, lease_owner, lease_until_ms, coverage_json,
                findings_json, error_code, created_at_ms, triggered_at_ms, started_at_ms, finished_at_ms
            FROM workspace_assessment_runs, ids WHERE run_id = (
                SELECT source_run_id FROM workspace_fix_proposals WHERE proposal_id = ?
            )""",
            (proposal_id,),
        )
        assert connection.execute("select count(*) from workspace_fix_proposals").fetchone()[0] == 4098
        assert connection.execute("select count(*) from workspace_assessment_runs").fetchone()[0] == 4099
    args = {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key}
    assert store._native_store_call("workspace_fix_verification_pending", args) is True
    assert store._native_store_call("verify_workspace_fix_proposals", {**args, "now_ms": now_ms}) is True
    after = store._native_store_call("get_workspace_fix_proposal", {"proposal_id": proposal_id})
    assert after["state"] == "verified_fixed" and after["verification_run_id"] == run_id
    with store._connect() as connection:
        assert (
            connection.execute(
                "select count(*) from workspace_fix_proposals "
                "where proposal_id like 'history-%' and verification_run_id is null"
            ).fetchone()[0]
            == 4097
        )


def assert_current_verification_after_recovered_schema(
    store: GuardStore, *, now_ms: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An older synthetic recovery replaces the DB while the same store remains live."""
    import sqlite3
    import time
    from contextlib import closing

    from codex_plugin_scanner.guard.sqlite_connection_cache import close_idle_store_connections
    from tests.workspace_verification_lock_support import assert_legacy_lock_interop, external_legacy_schema_lock

    args = {"codebase_key": KEYS.codebase_key, "worktree_key": KEYS.worktree_key}
    assert fixes._native_verification_available()
    assert store._native_store_call("workspace_fix_verification_pending", args) is False
    replacement = store.guard_home / "older-recovered.db"
    quarantine = store.guard_home / "older-recovery-original"
    quarantine.mkdir()
    with store._hold_storage_gate(exclusive=True):
        close_idle_store_connections(store.path)
        original = store.path.stat()
        with closing(sqlite3.connect(store.path)) as source, closing(sqlite3.connect(replacement)) as staged:
            source.backup(staged)
            staged.execute("drop index workspace_assessment_verify_newest")
            staged.execute("drop index workspace_fix_proposals_verify_eligible")
            staged.commit()
            assert staged.execute("pragma journal_mode=delete").fetchone() == ("delete",)
            versions = staged.execute("select version, applied_at from schema_migrations order by version").fetchall()
        if os.name != "nt":
            replacement.chmod(0o600)
        # Preserve the old fixture and its sidecars, as recovery does, rather
        # than altering the existing database in place or reopening GuardStore.
        for suffix in ("", "-wal", "-shm", "-journal"):
            old = Path(str(store.path) + suffix)
            if old.exists():
                old.replace(quarantine / old.name)
        replacement.replace(store.path)
        current = store.path.stat()
        assert (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino)
        with closing(sqlite3.connect(store.path)) as recovered:
            assert recovered.execute("pragma journal_mode=wal").fetchone() == ("wal",)
    assert not store._schema_is_current()
    before = assess(store, snapshot="before", at=now_ms - 400, findings=[finding()])
    proposal_id = seed_applied_verification_proposal(store, before)
    run_id = assess(store, snapshot="after", at=now_ms - 100, findings=[])
    assert (
        store._native_store_call("workspace_fix_verification_pending", args)
        == "workspace_fix_verification_schema_missing"
    )
    assert not store._schema_is_current()
    real = store._native_store_call
    calls: list[str] = []

    def observe(method: str, supplied: dict[str, object], **kwargs: Any) -> Any:
        calls.append(method)
        return real(method, supplied, **kwargs)

    def refuse_legacy(*_args: object, **_kwargs: object) -> bool:
        raise AssertionError("schema repair must not call the legacy verifier")

    def list_while_busy() -> None:
        calls.clear()
        started = time.monotonic()
        [listed] = fixes.list_proposals(store, KEYS, now_ms=now_ms)
        assert time.monotonic() - started < 5
        assert listed["proposal_id"] == proposal_id and listed["state"] == "applied"
        assert listed["verification_run_id"] is None
        assert calls == ["workspace_fix_verification_pending", "list_workspace_fix_proposals"]
        assert not store._schema_is_current()

    with monkeypatch.context() as patches:
        patches.setattr(store, "_native_store_call", observe)
        patches.setattr(fixes, "_settle_against_newest", refuse_legacy)
        # Both competing migration and WAL writer locks leave the old proposal readable.
        lock = store.guard_home / "schema-migration.lock"
        assert_legacy_lock_interop(lock)
        with external_legacy_schema_lock(lock):
            list_while_busy()
        with closing(sqlite3.connect(store.path)) as writer:
            writer.execute("BEGIN IMMEDIATE")
            try:
                list_while_busy()
            finally:
                writer.rollback()
        calls.clear()
        fixes.verify_proposals(store, KEYS, now_ms=now_ms)
    assert calls == [
        "workspace_fix_verification_pending",
        "workspace_fix_verification_pending",
        "verify_workspace_fix_proposals",
    ]
    assert store._schema_is_current()
    row = real("get_workspace_fix_proposal", {"proposal_id": proposal_id})
    assert row["state"] == "verified_fixed" and row["verification_run_id"] == run_id
    with closing(sqlite3.connect(store.path)) as connection:
        assert (
            connection.execute("select version, applied_at from schema_migrations order by version").fetchall()
            == versions
        )
