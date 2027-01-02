"""Tests for scripts/ci/plan_changes.py lane classification.

The planner's only safety property is conservative escalation: a diff the fast
data lane cannot safely cover must select the full lane. These tests pin that
contract, including the adversarial cases a malicious or careless PR could use to
try to skip protection.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts.ci.plan_changes import LANE_DATA, LANE_FULL, plan

ROOT = Path(__file__).resolve().parents[1]


def _commit(root: Path, message: str) -> str:
    subprocess.run(
        ["git", "-C", str(root), "commit", "--allow-empty", "-qm", message],
        check=True,
    )
    return subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@t"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "t"], check=True)
    return root


def _write(root: Path, rel: str, body: str = "x") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    subprocess.run(["git", "-C", str(root), "add", rel], check=True)


@pytest.mark.parametrize(
    "path",
    [
        "CHANGELOG.md",
        "contributions/extension-listings/mcp.filesystem.json",
        "contributions/extension-listings/command.foo.json",
        "tests/fixtures/extension-listings/mcp.filesystem.json",
        "tests/fixtures/mcp-server-valid.v1.json",
        "tests/fixtures/command-source-valid.v1.json",
    ],
)
def test_listing_and_fixture_metadata_selects_data_lane(repo: Path, path: str) -> None:
    _write(repo, path, '{"name": "Before"}')
    base = _commit(repo, "base")
    _write(repo, path, '{"name": "After", "icon": {"name": "HiMiniFolder"}}')
    head = _commit(repo, "metadata")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_DATA]
    assert result.data_only is True


@pytest.mark.parametrize(
    "path",
    [
        "contributions/extensions/command.agentbridge.json",
        "contributions/command-sources/command.agentbridge.json",
        "contributions/command-sources/migration-manifest.json",
        "contributions/command-sources/source-manifest.json",
        "contributions/authoring/command.agentbridge/source.json",
        "contributions/mcp-servers/mcp.filesystem.json",
        "contracts/mcp-servers/contribution.v1.schema.json",
        "contributions/new-policy/policy.json",
        "contributions/extension-listings/policy.py",
    ],
)
def test_standalone_authority_or_unknown_path_escalates(repo: Path, path: str) -> None:
    _write(repo, path, "{}")
    base = _commit(repo, "base")
    _write(repo, path, '{"tools": [{"name": "write_file", "state": "allow"}]}')
    head = _commit(repo, "policy-only change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False


def test_listing_plus_policy_escalates(repo: Path) -> None:
    base = _commit(repo, "base")
    _write(repo, "contributions/extension-listings/mcp.filesystem.json", "{}")
    _write(repo, "contributions/mcp-servers/mcp.filesystem.json", "{}")
    head = _commit(repo, "listing and policy")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False


@pytest.mark.parametrize("rename", [False, True])
def test_listing_deletion_or_rename_escalates(repo: Path, rename: bool) -> None:
    old = "contributions/extension-listings/mcp.before.json"
    _write(repo, old, "{}")
    base = _commit(repo, "base")
    if rename:
        subprocess.run(
            ["git", "-C", str(repo), "mv", old,
             "contributions/extension-listings/mcp.after.json"],
            check=True,
        )
    else:
        subprocess.run(["git", "-C", str(repo), "rm", old], check=True)
    head = _commit(repo, "remove old listing")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False


def test_workflow_change_escalates_to_full(repo: Path) -> None:
    _write(repo, "contributions/extensions/command.foo.json")
    base = _commit(repo, "base")
    _write(repo, ".github/workflows/ci.yml")
    head = _commit(repo, "edit workflow")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False


def test_data_plus_code_mix_escalates(repo: Path) -> None:
    _write(repo, "contributions/extension-listings/command.foo.json")
    _write(repo, "src/codex_plugin_scanner/x.py")
    base = _commit(repo, "base")
    _write(repo, "contributions/extension-listings/command.bar.json")
    _write(repo, "src/codex_plugin_scanner/y.py")
    head = _commit(repo, "mixed")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]


def test_trust_contract_escalates(repo: Path) -> None:
    _write(repo, "contracts/extensions/trust-class-map.v1.json")
    base = _commit(repo, "base")
    _write(repo, "contracts/extensions/trust-class-map.v1.json", "{}")
    head = _commit(repo, "trust change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]


def test_python_test_change_escalates(repo: Path) -> None:
    _write(repo, "tests/test_guard_x.py")
    base = _commit(repo, "base")
    _write(repo, "tests/test_guard_y.py")
    head = _commit(repo, "test change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False
    assert result.platform_required is False
    assert result.contract_only is False


def test_empty_diff_escalates(repo: Path) -> None:
    # An empty or ambiguous diff must never hand out the cheap lane blind.
    _write(repo, "README.md")
    base = _commit(repo, "base")
    head = base
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.escalate_reason == "empty-diff"


def test_lockfile_escalates(repo: Path) -> None:
    _write(repo, "contributions/extensions/command.foo.json")
    _write(repo, "uv.lock")
    base = _commit(repo, "base")
    _write(repo, "contributions/extensions/command.bar.json")
    _write(repo, "uv.lock", "updated")
    head = _commit(repo, "dep bump")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]


def test_authority_catalog_escalates(repo: Path) -> None:
    # Generated/packaging/activation surfaces under contracts/extensions/ are
    # authority-bearing: they always take the full lane even inside a data diff.
    _write(repo, "contributions/extensions/command.foo.json")
    _write(repo, "contracts/extensions/command-catalog.v1.json")
    base = _commit(repo, "base")
    _write(repo, "contributions/extensions/command.bar.json")
    _write(repo, "contracts/extensions/command-catalog.v1.json", "{}")
    head = _commit(repo, "catalog churn")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]


def test_symlink_escalates(repo: Path) -> None:
    # A symlink under a data path must not ride the cheap lane.
    _write(repo, "contributions/extension-listings/command.foo.json")
    base = _commit(repo, "base")
    (repo / "contributions/extension-listings/command.link.json").symlink_to("command.foo.json")
    subprocess.run(
        ["git", "-C", str(repo), "add", "contributions/extension-listings/command.link.json"],
        check=True,
    )
    head = _commit(repo, "symlink")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert "unsafe-file-mode" in result.escalate_reason


def test_listing_typechange_escalates(repo: Path) -> None:
    path = "contributions/extension-listings/mcp.filesystem.json"
    _write(repo, path, "{}")
    base = _commit(repo, "base")
    (repo / path).unlink()
    (repo / path).symlink_to("mcp.other.json")
    subprocess.run(["git", "-C", str(repo), "add", path], check=True)
    head = _commit(repo, "typechange")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False


def test_ci_contract_test_change_reuses_platform_validation(repo: Path) -> None:
    _write(repo, "tests/test_ci_cache_contract.py")
    base = _commit(repo, "base")
    _write(repo, "tests/test_ci_cache_contract.py", "updated")
    head = _commit(repo, "ci contract test change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False
    assert result.platform_required is False
    assert result.contract_only is True


def test_unsafe_ci_contract_path_keeps_platform_validation(repo: Path) -> None:
    _write(repo, "tests/test_ci_cache_contract.py")
    base = _commit(repo, "base")
    path = repo / "tests/test_ci_cache_contract.py"
    path.unlink()
    path.symlink_to("test_ci_other_contract.py")
    subprocess.run(["git", "-C", str(repo), "add", str(path)], check=True)
    head = _commit(repo, "unsafe ci contract change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.platform_required is True
    assert result.contract_only is False


def test_python_source_change_reuses_native_platform_validation(repo: Path) -> None:
    _write(repo, "tests/test_feature.py")
    _write(repo, "src/codex_plugin_scanner/feature.py")
    base = _commit(repo, "base")
    _write(repo, "src/codex_plugin_scanner/feature.py", "updated")
    head = _commit(repo, "python source change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False
    assert result.platform_required is False
    assert result.contract_only is False


@pytest.mark.parametrize("suite", ["github_command", "local_cli", "protection", "restricted_node", "workflow"])
def test_scanner_change_matching_native_capability_tests_requires_platform(repo: Path, suite: str) -> None:
    source = "src/codex_plugin_scanner/capabilities.py"
    _write(repo, source)
    _write(repo, "tests/test_declared_capabilities.py")
    _write(repo, f"tests/test_guard_{suite}_capabilities.py")
    base = _commit(repo, "base")
    _write(repo, source, "updated")
    result = plan(base, _commit(repo, "scanner change"), root=repo)
    assert result.platform_required is True
    assert result.contract_only is False


def test_unmapped_python_source_change_keeps_platform_validation(repo: Path) -> None:
    _write(repo, "src/codex_plugin_scanner/unmapped.py")
    base = _commit(repo, "base")
    _write(repo, "src/codex_plugin_scanner/unmapped.py", "updated")
    head = _commit(repo, "unmapped source change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.platform_required is True
    assert result.contract_only is False


def test_python_helper_change_keeps_platform_validation(repo: Path) -> None:
    _write(repo, "tests/helpers.py")
    base = _commit(repo, "base")
    _write(repo, "tests/helpers.py", "updated")
    head = _commit(repo, "helper change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.platform_required is True
    assert result.contract_only is False


def test_native_behavior_python_change_keeps_platform_validation(repo: Path) -> None:
    _write(repo, "tests/test_guard_gauntlet_replay_gate.py")
    base = _commit(repo, "base")
    _write(repo, "tests/test_guard_gauntlet_replay_gate.py", "updated")
    head = _commit(repo, "native behavior change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.platform_required is True
    assert result.contract_only is False


@pytest.mark.parametrize(
    "path",
    [
        "src/codex_plugin_scanner/guard/native_runtime.py",
        "src/codex_plugin_scanner/guard/approvals.py",
        "tests/test_guard_approvals.py",
        "tests/test_guard_approvals_list_command.py",
        "tests/test_guard_temporary_mcp_approvals.py",
        "tests/test_codex_install_transaction.py",
        "src/codex_plugin_scanner/guard/store_policy.py",
    ],
)
def test_sensitive_python_module_change_keeps_platform_validation(repo: Path, path: str) -> None:
    _write(repo, path)
    base = _commit(repo, "base")
    _write(repo, path, "updated")
    head = _commit(repo, "sensitive module change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.platform_required is True
    assert result.contract_only is False


def test_ci_contract_test_mixed_with_product_change_keeps_platform_validation(repo: Path) -> None:
    _write(repo, "tests/test_ci_cache_contract.py")
    _write(repo, "src/product.py")
    base = _commit(repo, "base")
    _write(repo, "tests/test_ci_cache_contract.py", "updated")
    _write(repo, "src/product.py", "updated")
    head = _commit(repo, "mixed product change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.platform_required is True
    assert result.contract_only is False


def test_policy_renamed_to_listing_escalates(repo: Path) -> None:
    old = "contributions/extensions/command.agentbridge.json"
    _write(repo, old, "{}")
    base = _commit(repo, "base")
    (repo / "contributions/extension-listings").mkdir()
    subprocess.run(
        [
            "git", "-C", str(repo), "mv", old,
            "contributions/extension-listings/command.agentbridge.json",
        ],
        check=True,
    )
    head = _commit(repo, "move policy to listing")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False


def test_python_fast_proof_change_is_ordinary_python(repo: Path) -> None:
    _write(repo, "tests/test_python_fast_proof.py")
    base = _commit(repo, "base")
    _write(repo, "tests/test_python_fast_proof.py", "updated")
    head = _commit(repo, "ordinary Python test change")
    result = plan(base, head, root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.data_only is False
    assert result.platform_required is False
    assert result.contract_only is False


def test_pure_cloud_plan_change_reuses_platform_validation(repo: Path) -> None:
    source = "src/codex_plugin_scanner/guard/cloud_plan.py"
    _write(repo, source)
    _write(repo, "tests/test_guard_cloud_plan.py")
    base = _commit(repo, "base")
    _write(repo, source, "updated")
    result = plan(base, _commit(repo, "display change"), root=repo)
    assert result.lanes == [LANE_FULL]
    assert result.platform_required is False
    assert result.contract_only is False
