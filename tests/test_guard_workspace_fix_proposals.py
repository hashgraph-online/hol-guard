"""Prepare, apply and verify reviewed dependency fixes for workspace findings."""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path

import pytest
from codex_plugin_scanner.guard import store_connection_schema as connection_schema
from codex_plugin_scanner.guard import workspace_assessment_fix_proposals as fixes
from codex_plugin_scanner.guard import workspace_assessment_store as assessments
from tests.workspace_fix_support import (
    FINDING_ID,
    FIXED_MANIFEST,
    KEYS,
    MANIFEST,
    NOW,
    T0,
    assess,
    native_binary,  # noqa: F401
    seeded_store,
    write_manifest,
)
from tests.workspace_fix_support import (
    prepare_fixture as _prepare,
)
from tests.workspace_fix_support import (
    prepared_fixture as _prepared,
)

pytestmark = pytest.mark.usefixtures("native_binary")


def test_prepare_edits_only_the_direct_version_specs_and_keeps_every_other_byte(tmp_path: Path) -> None:
    store, _root, manifest = _prepared(tmp_path)
    before = manifest.read_bytes()

    result = _prepare(store)

    [proposal] = result["proposals"]
    assert proposal["state"] == "prepared"
    assert proposal["manifest_path"] == "package.json"
    assert [(e["section"], e["from_spec"], e["to_spec"]) for e in proposal["edits"]] == [
        ("dependencies", "^1.2.0", "^1.2.9"),
        ("devDependencies", "~1.2.0", "~1.2.9"),
    ]
    assert proposal["base_sha256"] == hashlib.sha256(before).hexdigest()
    expected = FIXED_MANIFEST.replace("\n", "\r\n").encode()
    assert proposal["new_sha256"] == hashlib.sha256(expected).hexdigest()
    assert proposal["snapshot_digest"] == assessments.latest_assessed_run(store, KEYS)["snapshot_digest"]
    assert proposal["finding_id"] == FINDING_ID
    assert '-        "minimist": "^1.2.0"' in proposal["diff"]
    assert '+        "minimist": "^1.2.9"' in proposal["diff"]
    assert "other" not in "".join(line for line in proposal["diff"].splitlines() if line[:1] in "+-")
    assert manifest.read_bytes() == before, "prepare must not write"


def test_prepare_is_idempotent_and_supersedes_a_proposal_for_a_changed_manifest(tmp_path: Path) -> None:
    store, _root, manifest = _prepared(tmp_path)
    [first] = _prepare(store)["proposals"]
    [again] = _prepare(store)["proposals"]
    assert again["proposal_id"] == first["proposal_id"]

    manifest.write_bytes(manifest.read_bytes() + b"\n")
    [second] = _prepare(store)["proposals"]

    assert second["proposal_id"] != first["proposal_id"]
    states = {p["proposal_id"]: p["state"] for p in fixes.list_proposals(store, KEYS, now_ms=NOW)}
    assert states == {first["proposal_id"]: "stale", second["proposal_id"]: "prepared"}


def test_transitive_only_dependency_is_refused_with_a_reason(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path, finding_overrides={"package_name": "left-pad"})
    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)
    assert (caught.value.code, caught.value.status) == ("fix_unsupported", 422)
    assert caught.value.detail["reason"] == "transitive_dependency"


@pytest.mark.parametrize(
    ("spec", "reason"),
    [
        ("git+https://example.test/minimist.git", "spec_git_or_url"),
        ("https://example.test/minimist.tgz", "spec_git_or_url"),
        ("file:../minimist", "spec_local_path"),
        ("workspace:*", "spec_workspace_protocol"),
        ("npm:other@^1.2.0", "spec_npm_alias"),
        ("latest", "spec_dist_tag"),
        (">=1.2.0 <2", "spec_not_plain_semver"),
        ("1.x", "spec_not_plain_semver"),
    ],
)
def test_specs_that_are_not_plain_semver_are_refused(tmp_path: Path, spec: str, reason: str) -> None:
    store, _root, manifest = _prepared(tmp_path, spec=spec)
    before = manifest.read_bytes()
    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)
    assert caught.value.status == 422
    assert caught.value.detail["reason"] == reason
    assert manifest.read_bytes() == before


def test_a_declared_range_that_already_allows_the_fix_is_not_rewritten(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path, spec="^1.4.0")
    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)
    assert caught.value.detail["reason"] == "declared_range_already_covers_fix"


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"source_kind": "secret"}, "unsupported_source"),
        ({"ecosystem": "pypi"}, "unsupported_ecosystem"),
        ({"fix_version": None}, "no_fix_version"),
    ],
)
def test_only_supply_chain_npm_findings_with_a_fix_version_are_eligible(
    tmp_path: Path, overrides: dict[str, object], reason: str
) -> None:
    store, _root, _manifest = _prepared(tmp_path, finding_overrides=overrides)
    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)
    assert caught.value.detail["reason"] == reason


def test_a_finding_from_an_older_run_is_not_eligible(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path)
    assess(store, snapshot="later", at=T0 + 300, findings=[])
    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)
    assert (caught.value.code, caught.value.status) == ("finding_not_found", 404)


def test_unknown_worktree_has_no_proposals(tmp_path: Path) -> None:
    store = seeded_store(tmp_path, tmp_path)
    other = assessments.WorktreeKeys("a" * 64, "b" * 64)
    with pytest.raises(fixes.FixProposalError) as caught:
        fixes.prepare(store, other, FINDING_ID, now_ms=NOW)
    assert caught.value.status == 404


def test_a_symlinked_manifest_is_refused_and_never_followed(tmp_path: Path) -> None:
    root = tmp_path / "work"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"dependencies": {"minimist": "^1.2.0"}}', encoding="utf-8")
    (root / "package.json").symlink_to(outside)
    store = seeded_store(tmp_path, root)
    assess(store, snapshot="before", at=T0 + 100)

    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)

    assert caught.value.detail["reason"] == "manifest_is_symlink"
    assert outside.read_text(encoding="utf-8") == '{"dependencies": {"minimist": "^1.2.0"}}'


def test_a_symlinked_directory_is_not_entered(tmp_path: Path) -> None:
    root = tmp_path / "work"
    root.mkdir()
    real = tmp_path / "elsewhere"
    write_manifest(real)
    (root / "linked").symlink_to(real, target_is_directory=True)
    store = seeded_store(tmp_path, root)
    assess(store, snapshot="before", at=T0 + 100)

    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)

    assert caught.value.detail["reason"] == "transitive_dependency"


def test_dependency_directories_are_skipped_and_nested_manifests_are_found(tmp_path: Path) -> None:
    root = tmp_path / "work"
    write_manifest(root / "node_modules" / "dep")
    write_manifest(root / "packages" / "app")
    store = seeded_store(tmp_path, root)
    assess(store, snapshot="before", at=T0 + 100)

    [proposal] = _prepare(store)["proposals"]

    assert proposal["manifest_path"] == "packages/app/package.json"


def test_apply_replaces_the_manifest_atomically_keeps_its_mode_and_queues_verification(tmp_path: Path) -> None:
    store, root, manifest = _prepared(tmp_path)
    manifest.chmod(0o640)
    (root / "pnpm-lock.yaml").write_text("lockfileVersion: 9\n", encoding="utf-8")
    [proposal] = _prepare(store)["proposals"]
    inode_before = manifest.stat().st_ino

    result = fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 5)

    assert manifest.read_bytes() == FIXED_MANIFEST.replace("\n", "\r\n").encode()
    assert manifest.stat().st_ino != inode_before
    assert stat.S_IMODE(manifest.stat().st_mode) == 0o640
    assert sorted(p.name for p in root.iterdir()) == ["package.json", "pnpm-lock.yaml"], "no scratch files left"
    assert result["lockfile_update_required"] is True
    assert result["lockfiles"] == ["pnpm-lock.yaml"]
    assert result["proposal"]["state"] == "applied"
    assert result["proposal"]["applied_at_ms"] == NOW + 5
    assert result["verification_queued"] is True
    run_id = result["verification_run_id"]
    assert run_id
    with store._connect() as connection:
        row = connection.execute(
            "select trigger_kind, state from workspace_assessment_runs where run_id = ?", (run_id,)
        ).fetchone()
    assert tuple(row) == ("fix_verification", "queued")


def test_apply_on_a_paused_worktree_writes_nothing_and_claims_no_verification(tmp_path: Path) -> None:
    store, _root, manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    before = manifest.read_bytes()
    assert assessments.set_paused(store, KEYS, paused=True)

    with pytest.raises(fixes.FixProposalError) as caught:
        fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 5)

    assert (caught.value.code, caught.value.status) == ("worktree_paused", 409)
    assert manifest.read_bytes() == before
    [listed] = fixes.list_proposals(store, KEYS, now_ms=NOW + 6)
    assert listed["state"] == "prepared"
    with store._connect() as connection:
        queued = connection.execute(
            "select count(*) from workspace_assessment_runs where trigger_kind = 'fix_verification'"
        ).fetchone()[0]
    assert queued == 0

    assert assessments.set_paused(store, KEYS, paused=False)
    resumed = fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 7)
    assert resumed["verification_queued"] is True


def test_apply_where_the_platform_cannot_write_safely_keeps_the_proposal_prepared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _root, manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    before = manifest.read_bytes()

    def unsupported(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise fixes.native.WorkspaceFixError("fix_apply_unsupported")

    monkeypatch.setattr(fixes.native, "apply", unsupported)
    with pytest.raises(fixes.FixProposalError) as caught:
        fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 5)

    assert (caught.value.code, caught.value.status) == ("fix_apply_unsupported", 501)
    assert manifest.read_bytes() == before
    [listed] = fixes.list_proposals(store, KEYS, now_ms=NOW + 6)
    assert listed["state"] == "prepared"


def test_prepare_always_reports_whether_the_manifest_scan_was_truncated(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path)
    assert _prepare(store)["truncated"] is False

    root = tmp_path / "many"
    for index in range(201):
        (root / f"p{index:03}").mkdir(parents=True)
        (root / f"p{index:03}" / "package.json").write_text("{}", encoding="utf-8")
    write_manifest(root)
    other = seeded_store(tmp_path / "second", root)
    assess(other, snapshot="before", at=T0 + 100)
    assert fixes.prepare(other, KEYS, FINDING_ID, now_ms=NOW)["truncated"] is True


def test_prepare_persists_the_package_identity_for_later_verification(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    assert (proposal["ecosystem"], proposal["package_name"], proposal["fix_version"]) == ("npm", "minimist", "1.2.9")
    assert proposal["advisory_ids"] == ["GHSA-demo-0001"]
    assert proposal["rule_ids"] == ["known-malicious"]


def test_manifests_outside_the_assessment_inventory_get_no_proposal(tmp_path: Path) -> None:
    root = tmp_path / "work"
    write_manifest(root / "a" / "b" / "c" / "d" / "deep")
    write_manifest(root / "packages" / "app")
    store = seeded_store(tmp_path, root)
    assess(store, snapshot="before", at=T0 + 100)

    result = _prepare(store)

    assert [p["manifest_path"] for p in result["proposals"]] == ["packages/app/package.json"]


def test_a_fix_version_with_a_trailing_newline_is_refused(tmp_path: Path) -> None:
    store, _root, manifest = _prepared(tmp_path, finding_overrides={"fix_version": "1.2.9\n"})
    before = manifest.read_bytes()
    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)
    assert caught.value.detail["reason"] == "fix_version_not_plain_semver"
    assert manifest.read_bytes() == before


def test_a_spec_with_a_trailing_newline_is_refused_so_no_invalid_json_is_written(tmp_path: Path) -> None:
    store, _root, manifest = _prepared(tmp_path, spec="^1.2.0\\n")
    before = manifest.read_bytes()
    with pytest.raises(fixes.FixProposalError) as caught:
        _prepare(store)
    assert caught.value.detail["reason"] == "spec_not_plain_semver"
    assert manifest.read_bytes() == before


def test_stale_apply_is_a_conflict_and_writes_nothing(tmp_path: Path) -> None:
    store, _root, manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    edited = manifest.read_bytes().replace(b"1.0.0", b"1.0.1")
    manifest.write_bytes(edited)

    with pytest.raises(fixes.FixProposalError) as caught:
        fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 5)

    assert (caught.value.code, caught.value.status) == ("fix_proposal_stale", 409)
    assert caught.value.detail["reason"] == "manifest_changed"
    assert manifest.read_bytes() == edited
    [listed] = fixes.list_proposals(store, KEYS, now_ms=NOW + 6)
    assert listed["state"] == "stale"
    with pytest.raises(fixes.FixProposalError) as again:
        fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 7)
    assert again.value.code == "fix_proposal_stale"
    assert manifest.read_bytes() == edited


def test_apply_refuses_a_manifest_replaced_by_a_symlink(tmp_path: Path) -> None:
    store, _root, manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    target = tmp_path / "elsewhere.json"
    target.write_bytes(manifest.read_bytes())
    manifest.unlink()
    manifest.symlink_to(target)

    with pytest.raises(fixes.FixProposalError) as caught:
        fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 5)

    assert caught.value.status == 409
    assert target.read_bytes() == MANIFEST.replace("\n", "\r\n").encode()


def test_apply_runs_once_and_unknown_ids_are_not_found(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path)
    [proposal] = _prepare(store)["proposals"]
    fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 5)
    with pytest.raises(fixes.FixProposalError) as twice:
        fixes.apply(store, proposal["proposal_id"], now_ms=NOW + 6)
    assert (twice.value.code, twice.value.status) == ("fix_proposal_not_prepared", 409)
    with pytest.raises(fixes.FixProposalError) as missing:
        fixes.apply(store, "0" * 32, now_ms=NOW + 6)
    assert missing.value.status == 404


def test_list_is_bounded(tmp_path: Path) -> None:
    store, _root, manifest = _prepared(tmp_path)
    for _ in range(3):
        manifest.write_bytes(manifest.read_bytes() + b" ")
        _prepare(store)
    assert len(fixes.list_proposals(store, KEYS, limit=2, now_ms=NOW)) == 2
    assert len(fixes.list_proposals(store, KEYS, limit=10_000, now_ms=NOW)) == 3


def test_migration_34_adds_the_proposal_table_without_touching_other_tables(tmp_path: Path) -> None:
    store, _root, _manifest = _prepared(tmp_path)
    assert 34 in connection_schema._REQUIRED_SCHEMA_MIGRATION_VERSIONS
    with store._connect() as connection:
        versions = {row[0] for row in connection.execute("select version from schema_migrations")}
        tables = {row[0] for row in connection.execute("select name from sqlite_master where type = 'table'")}
    assert 34 in versions
    assert {"workspace_fix_proposals", "workspace_assessment_runs", "workspace_assessment_state"} <= tables
