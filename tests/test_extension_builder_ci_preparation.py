"""Source-only contributions must not need shared trust-map or main-sync edits."""

from __future__ import annotations

import json
import re
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts import refresh_extension_artifacts as refresh
from scripts.ci import detect_pending_extension_regen as detector
from tests.support.ci_workflow import expand_ci_job_actions

ROOT = Path(__file__).resolve().parents[1]


def write_json(root: Path, relative: str, value: object) -> Path:
    """Write an isolated authored input, never a product or test projection."""
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    """Keep production inputs and the real detector isolated from the tests."""
    bindings = {
        "command.git": "first-party",
        "command.cloud.aws": "trusted-library",
        "command.existing": "external",
    }
    for extension_id, trust_class in bindings.items():
        write_json(
            tmp_path,
            f"contracts/extensions/trust/{extension_id}.v1.json",
            {
                "schemaVersion": "guard.extension-trust-binding.v1",
                "extension": extension_id,
                "trustClass": trust_class,
            },
        )
    bindings_dir = tmp_path / "contracts/extensions/trust"
    # Seed a legacy aggregate copy; authored bindings remain the authority.
    write_json(
        tmp_path,
        "contracts/extensions/build-trust-class-map.v1.json",
        {
            "schemaVersion": "guard.extension-trust-class-map.v1",
            "publishers": {
                "hol": {"id": "hol", "displayName": "HOL"},
                "hol-curated": {"id": "hol-curated", "displayName": "HOL curated library"},
            },
            "classes": {
                "first-party": ["command.git"],
                "trusted-library": ["command.cloud.aws"],
                "external": ["command.existing"],
            },
        },
    )
    trust = tmp_path / "contracts/extensions/build-trust-class-map.v1.json"
    monkeypatch.setattr(refresh, "ROOT", tmp_path)
    monkeypatch.setattr(refresh, "TRUST_MAP", trust)
    monkeypatch.setattr(refresh, "TRUST_BINDINGS", bindings_dir)
    monkeypatch.setattr(detector, "ROOT", tmp_path)
    monkeypatch.setattr(refresh, "_detector", lambda: detector)
    return tmp_path, bindings_dir


def add_source(root: Path, identity: str) -> Path:
    """Only identity discovery is exercised here; Rust validates full sources."""
    return write_json(
        root,
        f"contributions/command-sources/{identity}.json",
        {"extension": {"extension_id": identity}},
    )


def _read_binding(bindings_dir: Path, extension_id: str) -> dict:
    return json.loads((bindings_dir / f"{extension_id}.v1.json").read_bytes())


def test_missing_command_and_mcp_ids_are_external_without_changing_reviewed_classes(checkout):
    root, bindings_dir = checkout
    sources = [
        add_source(root, "command.new-cli"),
        add_source(root, "command.git"),
        add_source(root, "command.cloud.aws"),
        write_json(root, "contributions/mcp-servers/mcp.new-server.json", {"id": "mcp.new-server"}),
    ]
    before = {path: path.read_bytes() for path in sources}
    assert refresh.sync_trust_map() is True
    # Missing ids gain authored external bindings; reviewed bindings unchanged.
    assert _read_binding(bindings_dir, "command.new-cli")["trustClass"] == "external"
    assert _read_binding(bindings_dir, "command.mcp-new-server")["trustClass"] == "external"
    assert _read_binding(bindings_dir, "command.git")["trustClass"] == "first-party"
    assert _read_binding(bindings_dir, "command.cloud.aws")["trustClass"] == "trusted-library"
    # The aggregate projection is regenerated from bindings for packaged runtimes.
    aggregate = json.loads((root / "contracts/extensions/build-trust-class-map.v1.json").read_bytes())
    assert "command.new-cli" in aggregate["classes"]["external"]
    assert "command.mcp-new-server" in aggregate["classes"]["external"]
    assert all(path.read_bytes() == content for path, content in before.items())
    assert refresh.sync_trust_map() is False


def test_legacy_descriptor_only_cannot_create_a_trust_binding(checkout):
    root, bindings_dir = checkout
    write_json(root, "contributions/extensions/command.orphan.json", {"id": "command.orphan"})
    refresh.sync_trust_map()
    assert not (bindings_dir / "command.orphan.v1.json").exists()
    assert (
        "command.orphan"
        not in json.loads((root / "contracts/extensions/build-trust-class-map.v1.json").read_bytes())["classes"][
            "external"
        ]
    )


def test_trust_only_does_not_build_or_read_generated_catalogs(checkout, monkeypatch, capsys):
    root, bindings_dir = checkout
    add_source(root, "command.new-cli")

    def unexpected(*args, **kwargs):
        pytest.fail("trust-only staging must not invoke native builds, fixtures, or generated catalogs")

    for name in ("pending_contribution_ids", "regenerate_projections", "refresh_directory_render", "verify", "_run"):
        monkeypatch.setattr(refresh, name, unexpected)
    assert refresh.main(["--trust-only"]) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True, "trust_map_changed": True}
    assert _read_binding(bindings_dir, "command.new-cli")["trustClass"] == "external"


def test_malformed_binding_is_not_silently_replaced(checkout):
    _, bindings_dir = checkout
    bad = bindings_dir / "command.broken.v1.json"
    bad.write_text("invalid JSON", encoding="utf-8")
    with pytest.raises(ValueError):
        refresh.main(["--trust-only"])
    assert bad.read_text() == "invalid JSON"


def test_hand_edited_aggregate_cannot_change_binding_policy(checkout):
    root, bindings_dir = checkout
    trust = root / "contracts/extensions/build-trust-class-map.v1.json"
    payload = json.loads(trust.read_bytes())
    payload["classes"]["first-party"].append("command.hand-edited")
    payload["classes"]["first-party"].append("command.existing")
    payload["classes"]["external"].remove("command.existing")
    trust.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    assert refresh.main(["--trust-only"]) == 0
    # Projection values never create bindings or promote an external extension.
    assert not (bindings_dir / "command.hand-edited.v1.json").exists()
    classes = json.loads(trust.read_bytes())["classes"]
    assert "command.hand-edited" not in classes["first-party"]
    assert "command.existing" in classes["external"]


def test_reviewed_binding_changes_regenerate_a_stale_legacy_map(checkout):
    root, bindings_dir = checkout
    binding = bindings_dir / "command.existing.v1.json"
    payload = json.loads(binding.read_bytes())
    payload["trustClass"] = "trusted-library"
    binding.write_text(json.dumps(payload))
    assert refresh.sync_trust_map()
    classes = json.loads((root / "contracts/extensions/build-trust-class-map.v1.json").read_bytes())["classes"]
    assert "command.existing" in classes["trusted-library"]
    assert "command.existing" not in classes["external"]


def test_absent_aggregate_is_generated_from_bindings(checkout):
    root, _bindings_dir = checkout
    trust = root / "contracts/extensions/build-trust-class-map.v1.json"
    trust.unlink()
    assert refresh.main(["--trust-only"]) == 0
    assert json.loads(trust.read_bytes()) == refresh._projected_aggregate()


def test_refresh_uses_build_generator_bytes_without_rewrite_churn(checkout):
    """A build-produced aggregate remains current across trust-only refreshes."""
    from scripts.build_native_command_program import canonical_bytes

    root, _bindings_dir = checkout
    trust = root / "contracts/extensions/build-trust-class-map.v1.json"
    expected = canonical_bytes(refresh._projected_aggregate())
    trust.write_bytes(expected)
    assert refresh.sync_trust_map() is False
    assert trust.read_bytes() == expected


def test_stale_contributor_branch_prepares_on_merge_without_rebase(checkout):
    root, bindings_dir = checkout

    def git(*arguments):
        return subprocess.check_output(["git", "-C", str(root), *arguments], text=True).strip()

    git("init", "-q", "-b", "main")
    git("config", "user.name", "CI regression")
    git("config", "user.email", "ci@example.invalid")
    for relative in ("scripts/refresh_extension_artifacts.py", "scripts/ci/detect_pending_extension_regen.py"):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    git("add", ".")
    git("commit", "-qm", "baseline")
    git("checkout", "-qb", "contributor")
    contribution = write_json(root, "contributions/mcp-servers/mcp.new-server.json", {"id": "mcp.new-server"})
    git("add", ".")
    git("commit", "-qm", "source-only contribution")
    contributor_tip = git("rev-parse", "HEAD")
    git("checkout", "-q", "main")
    add_source(root, "command.unrelated-main")
    git("add", ".")
    git("commit", "-qm", "main advanced independently")
    git("merge", "--no-ff", "-qm", "synthetic PR merge", "contributor")
    completed = subprocess.run(
        [sys.executable, "scripts/refresh_extension_artifacts.py", "--trust-only"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    assert json.loads(completed.stdout)["ok"] is True
    aggregate = json.loads((root / "contracts/extensions/build-trust-class-map.v1.json").read_bytes())
    assert aggregate["classes"]["external"] == [
        "command.existing",
        "command.mcp-new-server",
        "command.unrelated-main",
    ]
    assert git("rev-parse", "contributor") == contributor_tip
    assert _read_binding(bindings_dir, "command.mcp-new-server")["trustClass"] == "external"
    assert _read_binding(bindings_dir, "command.unrelated-main")["trustClass"] == "external"
    assert json.loads(contribution.read_bytes()) == {"id": "mcp.new-server"}


def test_trust_binding_parser_imports_without_installed_dependencies():
    result = subprocess.run(
        [
            sys.executable,
            "-S",
            "-c",
            "import sys; sys.path.insert(0, 'src'); "
            "from codex_plugin_scanner.guard.runtime.extension_trust import trust_binding_index; "
            "assert 'codex_plugin_scanner.scanner' not in sys.modules",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_builder_stages_trust_before_dependency_install_and_native_build():
    workflow = yaml.safe_load((ROOT / ".github/workflows/nightly-native.yml").read_text())
    events = workflow.get("on", workflow.get(True))
    assert "pull_request_target" not in events
    assert workflow["permissions"] == {"contents": "read"}
    steps = workflow["jobs"]["extension-builder"]["steps"]
    checkout_step = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))
    assert "ref" not in checkout_step["with"]  # Use GitHub's merge checkout, not the stale PR head.
    trust = next(i for i, step in enumerate(steps) if "--trust-only" in step.get("run", ""))
    install = next(i for i, step in enumerate(steps) if "uv sync" in step.get("run", ""))
    build = next(i for i, step in enumerate(steps) if "cargo build" in step.get("run", ""))
    prepare = next(
        i for i, step in enumerate(steps) if step.get("name") == "Prepare and verify current extension projections"
    )
    tests = next(i for i, step in enumerate(steps) if step.get("name") == "Run builder and contribution trust tests")
    assert trust < install < build < prepare < tests
    assert "continue-on-error" not in steps[trust]
    run = steps[prepare]["run"]
    assert run.count("scripts/prepare_extension_contribution.py") == 2
    assert "scripts/prepare_extension_contribution.py --check" in run
    assert 'scripts/prepare_extension_contribution.py --check "${arguments[@]}"' in run
    assert "verify_native_command_program.py" not in run  # Do not compile/verify the same projections twice.
    for path in (
        "test_guard_extension_trust.py",
        "test_guard_extension_contribution.py",
        "test_guard_mcp_server_contribution.py",
    ):
        assert path in steps[tests]["run"]
    verifier = "scripts/ci/verify_extension_builder_install.py"
    install_wheel = next(step for step in steps if verifier in step.get("run", ""))
    assert (ROOT / verifier).is_file()
    quality = next(step for step in steps if step.get("name") == "Check authoring source quality")
    assert verifier in quality["run"]
    assert verifier in install_wheel["run"]


def test_shared_rust_setup_stages_trust_before_toolchain_installation():
    action = yaml.safe_load((ROOT / ".github/actions/setup-rust/action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    steps = action["runs"]["steps"]
    trust = next(i for i, step in enumerate(steps) if "--trust-only" in step.get("run", ""))
    install = next(i for i, step in enumerate(steps) if "rustup toolchain install" in step.get("run", ""))
    assert trust < install
    assert steps[trust]["shell"] == "bash"
    run = steps[trust]["run"]
    assert "command -v python3" in run
    assert "scripts/refresh_extension_artifacts.py --trust-only" in run
    assert "if" not in steps[trust]
    assert "continue-on-error" not in steps[trust]


def test_shared_rust_setup_prepares_source_only_mcp_without_product_imports(checkout):
    root, _bindings = checkout
    trust = root / "contracts/extensions/build-trust-class-map.v1.json"
    original = json.loads(trust.read_bytes())
    contribution = write_json(root, "contributions/mcp-servers/mcp.new-server.json", {"id": "mcp.new-server"})
    source_bytes = contribution.read_bytes()
    for relative in ("scripts/refresh_extension_artifacts.py", "scripts/ci/detect_pending_extension_regen.py"):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    action = yaml.safe_load((ROOT / ".github/actions/setup-rust/action.yml").read_text())
    step = next(step for step in action["runs"]["steps"] if "--trust-only" in step.get("run", ""))
    assert "scripts/refresh_extension_artifacts.py --trust-only" in step["run"]
    assert "command -v python3" in step["run"]
    for changed in (True, False):
        completed = subprocess.run(
            [sys.executable, "scripts/refresh_extension_artifacts.py", "--trust-only"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        assert json.loads(completed.stdout) == {"ok": True, "trust_map_changed": changed}
    updated = json.loads(trust.read_bytes())
    assert updated == {
        **original,
        "classes": {
            **original["classes"],
            "external": ["command.existing", "command.mcp-new-server"],
        },
    }
    assert contribution.read_bytes() == source_bytes


@pytest.mark.parametrize(
    ("workflow_name", "job_name"),
    [
        ("ci.yml", "native-command-evaluators"),
        ("nightly-native.yml", "linux-build"),
        ("nightly-native.yml", "windows-build"),
        ("nightly-native.yml", "macos-build"),
    ],
)
def test_native_builds_stage_shared_trust_before_compilation(workflow_name, job_name):
    workflow = expand_ci_job_actions(yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text()))
    steps = workflow["jobs"][job_name]["steps"]
    setup = next(i for i, step in enumerate(steps) if step.get("uses") == "./.github/actions/setup-rust")
    build = next(
        i
        for i, step in enumerate(steps)
        if "cargo build" in step.get("run", "") or "build-native-wheel-macos.sh" in step.get("run", "")
    )
    assert setup < build
    if "if" in steps[setup]:
        # Binary reuse may skip the toolchain, never fresh trust defaults.
        rebuild = "steps.evaluator-cache.outputs.cache-hit != 'true' && env.HOL_GUARD_CI_FAST_NATIVE"
        assert steps[setup]["if"] == f"{rebuild} != 'true'"
        ordinary = next(
            i for i, step in enumerate(steps) if step.get("uses") == "./.github/actions/fast-native-runtime"
        )
        assert steps[ordinary]["if"] == f"{rebuild} == 'true'"
        assert "continue-on-error" not in steps[ordinary]
        trust = next(i for i, step in enumerate(steps) if "--trust-only" in step.get("run", ""))
        restore = next(i for i, step in enumerate(steps) if step.get("id") == "evaluator-cache")
        assert trust < restore < min(setup, ordinary)
        assert "if" not in steps[trust]
        assert "continue-on-error" not in steps[trust]
    assert "continue-on-error" not in steps[setup]


def test_installed_linux_retirement_proofs_each_run_on_one_machine():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    job = jobs["mcp-installed-retirement"]
    assert job["strategy"]["matrix"]["runtime"] == ["current", "previous"]
    proofs = {step["name"]: step.get("if") for step in job["steps"] if step.get("name", "").startswith("Prove ")}
    assert proofs
    for name, condition in proofs.items():
        runtime = "previous" if "prior" in name or "previous stable" in name else "current"
        assert condition == f"matrix.runtime == '{runtime}'", name
    conditions = [*proofs.values()]
    assert conditions.count("matrix.runtime == 'current'") == conditions.count("matrix.runtime == 'previous'")


def test_installed_windows_discovery_shards_cover_each_fixture_once():
    verifier = ROOT / "scripts/ci/verify_extension_builder_install.py"
    shards = runpy.run_path(str(verifier))["DISCOVERY_SHARDS"]
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    job = jobs["windows-installed-discovery"]
    lanes = tuple(
        f"{proof}-retirement-{kind}" for proof in ("mcp", "state", "lifecycle") for kind in ("current", "prior")
    )
    assert [*shards, *lanes] == job["strategy"]["matrix"]["discovery-shard"]
    steps = {step.get("name"): step for step in job["steps"]}
    discovery = steps["Check installed Windows discovery and replay"]
    relays = [steps[f"Prove installed Windows {kind} MCP relays"] for kind in ("current", "prior stable")]
    assert discovery["if"] == "${{ !contains(matrix.discovery-shard, '-retirement-') }}"
    assert all("-retirement-" in lane for lane in lanes) and not any("-retirement-" in shard for shard in shards)
    install = steps["Install the current and prior stable Windows packages"]
    assert install["if"] == "contains(matrix.discovery-shard, '-retirement-')"
    assert install["run"].count("uv pip install --python") == 2
    # Every lane uses the packages, and every retirement proof runs in one lane.
    proofs = {name: step["if"] for name, step in steps.items() if (name or "").startswith("Prove installed Windows")}
    assert len(proofs) == 16
    for name, condition in proofs.items():
        proof = "state"
        if "MCP relays" in name:
            proof = "mcp"
        elif "lifecycle" in name:
            proof = "lifecycle"
        kind = "prior" if "prior stable" in name else "current"
        assert condition == f"matrix.discovery-shard == '{proof}-retirement-{kind}'", name
    # Both runtimes run every relay proof; the child watchdog needs only the current one.
    files = [re.findall(r"tests/(test_\w+)\.py", step["run"]) for step in relays]
    assert (
        set(files[0])
        == set(files[1])
        == {
            "test_installed_mcp_retirement",
            "test_installed_fleet_inventory_projection",
            "test_installed_policy_projection",
            "test_installed_policy_snapshot_hook_observations",
            "test_contained_plan_binding",
            "test_native_review_reuse_fail_closed",
            "test_installed_contained_runner_retirement",
            "test_installed_policy_claim_binding",
            "test_installed_runtime_identity_launch_groups",
            "test_installed_policy_trust_bundle_pages",
            "test_installed_consumer_history",
            "test_installed_extension_control_prepare",
            "test_installed_settings_policy_view",
            "test_structural_sql_contract",
        }
    )
    structural_sql_command = re.compile(
        r"^[ \t]*& \$python -m pytest -q tests/test_structural_sql_contract\.py --tb=short[ \t]*$",
        re.MULTILINE,
    )
    assert all(len(structural_sql_command.findall(step["run"])) == 1 for step in relays)
    assert all(lane.count("test_installed_settings_policy_view") == 1 for lane in files)
    assert all(lane.count("test_installed_runtime_identity_launch_groups") == 1 for lane in files)
    for step, kind in zip(relays, ("current", "previous"), strict=True):
        assert "continue-on-error" not in step
        assert step["env"]["HOL_GUARD_MCP_RUNTIME_KIND"] == step["env"]["HOL_GUARD_HISTORY_RUNTIME_KIND"] == kind
        assert f'"windows-mcp-{kind}/Scripts/python.exe"' in step["run"]
        assert "test_installed_mcp_relay_uses_real_native_decisions" in step["run"]
        inspection = (
            "tests/test_native_review_reuse_fail_closed.py::test_read_only_review_renders_without_consuming_a_grant"
        )
        assert step["run"].count(inspection) == 1
    assert "test_windows_installed_mcp_session_watchdog_retires_child" in relays[0]["run"]
    assert all(step["run"].count("tests/test_installed_fleet_inventory_projection.py") == 1 for step in relays)
    # The mixed-runtime proof in the current lane must bind the real prior package too.
    assert "$env:HOL_GUARD_MCP_PREVIOUS_BINARY = $priorRuntime" in relays[0]["run"]
    assert '"windows-mcp-previous/Scripts/python.exe"' in relays[0]["run"]
    assert 's.manifest.source_sha == "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"' in relays[0]["run"]
    assert job["needs"] == ["plan", "windows-installed-wheel"]
    required = next(job for job in jobs.values() if job.get("name") == "hol-guard / required")
    assert {"windows-installed-discovery", "windows-installed-wheel", "cross-platform"} <= set(required["needs"])
    labels = [label for members in shards.values() for label in members]
    assert len(labels) == len(set(labels))
    assert set(labels) == {
        "cli",
        "help",
        "click",
        "oclif-colon",
        "oclif-space",
        "mcp",
        "cli-schema",
        "cli-reviewed",
        "click-shape",
        "mcp-shape",
        "mcp-replay-binding",
        "large-transport",
    }
    assert "mcp-replay-binding" in shards["mcp"]
