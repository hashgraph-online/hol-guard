"""Pull requests reuse only compiler state that main's own warm workflow saved."""

from __future__ import annotations

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.ci import compiler_state, rust_test_state, source_ids
from scripts.ci.fast_native_runtime import Outcome
from tests.support.ci_workflow import composite_action_steps, load_ci_workflow

ROOT = Path(__file__).resolve().parents[1]
WARM = ROOT / compiler_state.WARM_WORKFLOW
REPOSITORY = 7
ENVIRONMENT = {"RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "ImageOS": "ubuntu24"}
NAME = compiler_state.artifact_name("evaluators", ENVIRONMENT)


def _state(profile: Path) -> Path:
    for name in compiler_state.STATE_DIRECTORIES:
        (profile / name).mkdir(parents=True)
    return profile


def test_a_placed_state_replaces_the_complete_generation(tmp_path: Path) -> None:
    # A new source record must never date a fingerprint left over from an
    # unrelated earlier compiler state. Only entries outside the state remain.
    import json

    unpacked, profile = _state(tmp_path / "unpacked"), _state(tmp_path / "release")
    record = json.dumps(
        {"version": 2, "time": 1_700_000_000, "ids": {"rust/lib.rs": "file 420 " + "a" * 64}, "reusable": True}
    )
    (unpacked / source_ids.RECORD).write_text(record)
    (unpacked / "deps" / "libshared.rlib").write_text("new")
    (unpacked / "incremental" / "crate-1").mkdir()
    (unpacked / "incremental" / "crate-1" / "session").write_text("new")
    (profile / "deps" / "libshared.rlib").write_text("old")
    (profile / "deps" / "libother.rlib").write_text("stale")
    (profile / "incremental" / "crate-1").mkdir()
    (profile / "incremental" / "crate-1" / "stale").write_text("old")
    (profile / "unrelated").write_text("kept")
    compiler_state.place(unpacked, profile)
    assert (profile / "deps" / "libshared.rlib").read_text() == "new"
    assert not (profile / "deps" / "libother.rlib").exists()
    assert (profile / "unrelated").read_text() == "kept"
    assert (profile / source_ids.RECORD).read_text() == record
    assert [path.name for path in (profile / "incremental" / "crate-1").iterdir()] == ["session"]


def _artifact(run_id: int, hour: int = 1, *, name: str = NAME, expired: bool = False, **source: Any) -> dict[str, Any]:
    origin = {"id": run_id, "head_branch": "main", "repository_id": REPOSITORY, "head_repository_id": REPOSITORY}
    created = f"2026-12-23T{hour:02d}:00:00Z"
    return {"name": name, "expired": expired, "created_at": created, "workflow_run": {**origin, **source}}


def _api(artifacts: list[dict[str, Any]], **run: str) -> compiler_state.Api:
    trusted = {"path": compiler_state.WARM_WORKFLOW, "event": "push", "head_branch": "main"}

    def get(path: str) -> Mapping[str, Any]:
        return {"artifacts": artifacts} if path.startswith("actions/artifacts?") else {**trusted, **run}

    return get


def test_the_newest_state_from_main_wins() -> None:
    found = compiler_state.newest_state(NAME, REPOSITORY, _api([_artifact(1, 3), _artifact(2, 9), _artifact(3, 5)]))
    assert found == 2


@pytest.mark.parametrize(
    "artifact",
    [
        _artifact(1, head_branch="feature"),
        # A fork may also call its branch main.
        _artifact(1, head_repository_id=8),
        _artifact(1, repository_id=8),
        _artifact(1, expired=True),
        _artifact(1, name=f"{NAME}-other"),
        {**_artifact(1), "workflow_run": None},
    ],
)
def test_state_from_anywhere_else_is_ignored(artifact: dict[str, Any]) -> None:
    assert compiler_state.newest_state(NAME, REPOSITORY, _api([artifact])) is None


@pytest.mark.parametrize(
    "run",
    [
        {"path": ".github/workflows/ci.yml"},
        {"path": ".github/workflows/native-ci-cache-warm.yml"},
        {"event": "pull_request"},
        {"head_branch": "feature"},
    ],
)
def test_state_from_another_kind_of_run_is_ignored(run: dict[str, str]) -> None:
    assert compiler_state.newest_state(NAME, REPOSITORY, _api([_artifact(1)], **run)) is None


def test_find_reports_the_run_that_saved_the_state(monkeypatch, capsys) -> None:
    monkeypatch.setattr(source_ids, "dating_supported", lambda: True)
    for key, value in {**ENVIRONMENT, "GITHUB_REPOSITORY_ID": "7"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(compiler_state, "github_api", lambda _environment: None)
    monkeypatch.setattr(compiler_state, "newest_state", lambda *_arguments: 42)
    assert compiler_state.main(["find", "--family", "evaluators"]) == 0
    assert capsys.readouterr().out == f"name={NAME}\nrun-id=42\n"


def test_a_failed_lookup_means_building_from_nothing(monkeypatch, capsys) -> None:
    monkeypatch.setattr(source_ids, "dating_supported", lambda: True)
    for key, value in {**ENVIRONMENT, "GITHUB_REPOSITORY_ID": "7"}.items():
        monkeypatch.setenv(key, value)

    def unavailable(_path: str) -> Mapping[str, Any]:
        raise OSError("offline")

    monkeypatch.setattr(compiler_state, "github_api", lambda _environment: unavailable)
    assert compiler_state.main(["find", "--family", "evaluators"]) == 0
    assert capsys.readouterr().out == f"name={NAME}\n"


def test_unsupported_dating_neither_downloads_nor_publishes_dated_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    for key, value in {**ENVIRONMENT, "GITHUB_REPOSITORY_ID": "7"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(source_ids, "dating_supported", lambda: False)
    monkeypatch.setattr(compiler_state, "newest_state", lambda *_args: pytest.fail("unusable dated lookup"))
    assert compiler_state.main(["find", "--family", "evaluators"]) == 0
    assert capsys.readouterr().out == f"name={NAME}\n"
    monkeypatch.setattr(compiler_state, "trim", lambda *_args: pytest.fail("unusable dated archive"))
    assert compiler_state.main(["trim", "--directory", str(tmp_path), "--family", "evaluators"]) == 1
    assert capsys.readouterr().out == "saved=false\n"
    # Non-dated Windows test state remains eligible, even without descriptor dating.
    monkeypatch.setattr(compiler_state, "github_api", lambda _env: None)
    monkeypatch.setattr(compiler_state, "newest_state", lambda *_args: 42)
    assert compiler_state.main(["find", "--family", "windows-tests-command"]) == 0
    assert "run-id=42\n" in capsys.readouterr().out


@pytest.mark.parametrize("family", ["evaluators", "windows-tests-command"])
def test_warmer_refuses_a_nonreusable_record(
    family: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(source_ids, "dating_supported", lambda: True)
    monkeypatch.setattr(source_ids, "capture", lambda _root: None)
    _state(tmp_path)
    (tmp_path / "incremental/guard-1").mkdir()
    source_ids._write_record(tmp_path, None)
    assert compiler_state.main(["trim", "--directory", str(tmp_path), "--family", family]) == 1
    assert capsys.readouterr().out == "saved=false\n"


@pytest.mark.parametrize(("mode", "expected"), [("preflight", 4), ("rollback", 3), ("uncertain", 2)])
def test_place_cli_distinguishes_untouched_rolled_back_and_uncertain(
    mode: str, expected: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(compiler_state, "ROOT", tmp_path)
    profile = _state(tmp_path / "rust/target/release")
    (profile / "deps/old").write_bytes(b"old")
    source_ids._write_record(profile, {"rust/lib.rs": "file 420 " + "a" * 64})
    stage = compiler_state.prepare_stage(profile)
    unpacked = stage / "unpacked"
    if mode == "preflight":
        unpacked.mkdir()
    else:
        _state(unpacked)
        source_ids._write_record(unpacked, {"rust/lib.rs": "file 420 " + "b" * 64})
    replace = Path.replace
    moved = 0

    def fail(source: Path, target: Path) -> Path:
        nonlocal moved
        moved += 1
        if source == unpacked / source_ids.RECORD or (
            mode == "uncertain" and source.parent.name.startswith("compiler-state-backup-")
        ):
            raise OSError("synthetic placement failure")
        return replace(source, target)

    monkeypatch.setattr(Path, "replace", fail)
    assert compiler_state.main(["place", "--directory", str(profile), "--unpacked", str(unpacked)]) == expected
    if mode == "preflight":
        assert moved == 0
    if mode != "uncertain":
        assert (profile / "deps/old").read_bytes() == b"old"
        assert source_ids.read_record(profile / source_ids.RECORD)["ids"] == {"rust/lib.rs": "file 420 " + "a" * 64}
    else:
        assert list(profile.parent.glob("compiler-state-backup-*"))


def test_trim_keeps_dependencies_and_compiler_state(tmp_path: Path) -> None:
    release = _state(tmp_path)
    (release / "incremental" / "guard_command-1abc").mkdir()
    (release / "incremental" / "hol_guard_runtime-2def").mkdir()
    dropped = ("libguard_command-aa.rlib", "guard_command-aa.d", "hol_guard_runtime-bb.exe")
    kept = ("libserde-cc.rlib", "libguard_command_extra-dd.rlib")
    for name in (*dropped, *kept):
        (release / "deps" / name).touch()
    for name in ("guard-command-ee", "serde-ff"):
        (release / ".fingerprint" / name).mkdir()
    assert compiler_state.trim(release) == len(dropped) + 1
    assert {path.name for path in (release / "deps").iterdir()} == set(kept)
    assert [path.name for path in (release / ".fingerprint").iterdir()] == ["serde-ff"]
    assert len(list((release / "incremental").iterdir())) == 2


@pytest.mark.parametrize(("built", "has_state"), [("fast", True), ("ordinary", False), ("nothing", False)])
def test_the_warmer_fails_when_a_build_leaves_no_state(
    tmp_path: Path, monkeypatch, capsys, built: str, has_state: bool
) -> None:
    for key, value in ENVIRONMENT.items():
        monkeypatch.setenv(key, value)
    if built != "nothing":
        _state(tmp_path)
        if built == "fast":
            (tmp_path / "incremental/guard-1").mkdir()
            source_ids._write_record(tmp_path, {"rust/lib.rs": "file 420 " + "a" * 64})
    monkeypatch.setattr(source_ids, "dating_supported", lambda: True)
    assert compiler_state.main(["trim", "--directory", str(tmp_path), "--family", "evaluators"]) == (
        0 if has_state else 1
    )
    named = f"name={NAME}\n" if has_state else ""
    assert capsys.readouterr().out == f"saved={str(has_state).lower()}\n{named}"


@pytest.mark.parametrize(
    "family",
    [
        "clippy",
        "evaluators",
        "runtime",
        "macos-runtime",
        "macos-runtime-build-tools",
        "rust-tests-core",
        "windows-tests-command",
    ],
)
def test_a_changed_build_setting_gives_the_state_a_new_name(tmp_path: Path, family: str) -> None:
    files = next(files for start, files in compiler_state.RECIPES.items() if family.startswith(start))
    for name in (*files, compiler_state.MANIFEST):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes((ROOT / name).read_bytes())
    before = compiler_state.recipe(family, tmp_path)
    assert compiler_state.artifact_name(family, ENVIRONMENT) == f"compiler-state-{family}-{before}-Linux-X64-ubuntu24"
    seen = {before}
    for name in files:
        with (tmp_path / name).open("a", encoding="utf-8") as recipe:
            recipe.write("# changed\n")
        seen.add(compiler_state.recipe(family, tmp_path))
    assert len(seen) == len(files) + 1
    # The manifest counts only where it sets compiler options, so a pull request
    # that adds a dependency or a version still finds main's state.
    manifest = tmp_path / compiler_state.MANIFEST
    text = manifest.read_text(encoding="utf-8")
    current = compiler_state.recipe(family, tmp_path)
    manifest.write_text(text + '\n[workspace.dependencies.example]\nversion = "1"\n', encoding="utf-8")
    assert compiler_state.recipe(family, tmp_path) == current
    manifest.write_text(text + '\n[profile.release.package.example]\nopt-level = "z"\n', encoding="utf-8")
    assert compiler_state.recipe(family, tmp_path) not in seen


def test_choosing_another_test_to_run_keeps_the_saved_state(tmp_path: Path) -> None:
    chosen = "scripts/ci/windows_native_test_suites.py"
    family = "windows-tests-runtime"
    files = next(files for start, files in compiler_state.RECIPES.items() if family.startswith(start))
    for name in (*files, compiler_state.MANIFEST, chosen):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes((ROOT / name).read_bytes())
    before = compiler_state.recipe(family, tmp_path)
    (tmp_path / chosen).write_text("SUITES = {}\n", encoding="utf-8")
    assert compiler_state.recipe(family, tmp_path) == before
    assert (compiler_state.ROOT / chosen).is_file()
    assert all(chosen not in files for files in compiler_state.RECIPES.values())
    # What still names the state must not hold the list again.
    compiler = (compiler_state.ROOT / "scripts/ci/windows_native_tests.py").read_text(encoding="utf-8")
    assert "from scripts.ci.windows_native_test_suites import SUITES, Target" in compiler
    assert "SUITES:" not in compiler


def test_every_profile_table_of_the_manifest_is_part_of_the_name() -> None:
    text = (ROOT / compiler_state.MANIFEST).read_text(encoding="utf-8")
    kept = compiler_state.profile_settings(text)
    assert kept.count("[profile.") == text.count("\n[profile.") > 1
    assert 'opt-level = "s"' in kept and "[workspace" not in kept


def test_main_saves_a_new_state_as_soon_as_a_build_setting_changes() -> None:
    # PyYAML reads the workflow key "on" as True.
    paths = yaml.safe_load(WARM.read_text(encoding="utf-8"))[True]["push"]["paths"]
    for name in {compiler_state.MANIFEST, *(name for files in compiler_state.RECIPES.values() for name in files)}:
        assert any(name == path or (path.endswith("/**") and name.startswith(path[:-2])) for path in paths), name


def test_only_a_push_to_main_can_save_state() -> None:
    pack, upload = composite_action_steps("save-compiler-state")
    assert pack["if"] == "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    assert upload["if"] == "steps.pack.outputs.saved == 'true'"
    # Only main's warm workflow, and the action it calls, may name the saver.
    users = {
        path.relative_to(ROOT / ".github").as_posix()
        for path in (ROOT / ".github").rglob("*.yml")
        if "uses: ./.github/actions/save-compiler-state" in path.read_text(encoding="utf-8")
    }
    assert users == {"workflows/pull-request-compiler-state.yml", "actions/fast-native-runtime/action.yml"}
    workflow = load_ci_workflow()
    assert workflow["permissions"]["actions"] == "read"


def test_the_warmer_compiles_the_tests_as_pull_requests_do() -> None:
    warm = yaml.safe_load(WARM.read_text(encoding="utf-8"))["jobs"]
    recipe = composite_action_steps("ci-job-rust-workspace")
    job = warm["pull-request-rust-test-state"]
    assert set(job["strategy"]["matrix"]["partition"]) == set(rust_test_state.PACKAGES)

    def commands(steps: list[dict[str, Any]], text: str) -> list[str]:
        run = next(step["run"] for step in steps if text in step.get("run", ""))
        return [line.strip() for line in run.splitlines() if not line.strip().startswith("#")]

    assert commands(job["steps"], "CARGO_PROFILE_TEST") == commands(recipe, "CARGO_PROFILE_TEST")
    route = commands(job["steps"], "RUSTC_WORKSPACE_WRAPPER")
    recipe_route = commands(recipe, "RUSTC_WORKSPACE_WRAPPER")
    assert route[:3] == recipe_route[:3]
    # The warmer's flags have to match, or rustc discards the saved state.
    assert job["env"]["HOL_GUARD_CI_FAST_NATIVE"] == "true"
    assert job["env"]["HOL_GUARD_CI_COMMAND_LIBRARY"] == (
        "${{ matrix.partition == 'command' && 'optimized' || 'unoptimized' }}"
    )
    assert 'if [[ "$CARGO_CHECK" == test-command-programs-* ]]; then' in recipe_route
    assert 'echo "HOL_GUARD_CI_COMMAND_LIBRARY=optimized" >> "$GITHUB_ENV"' in recipe_route
    ordinary = (
        "${{ github.event_name == 'pull_request' && github.base_ref == 'main' && "
        "!startsWith(github.head_ref, 'release-please--') }}"
    )
    jobs = load_ci_workflow()["jobs"]
    for name in ("native-workspace", "native-workspace-runtime"):
        assert jobs[name]["env"]["HOL_GUARD_CI_FAST_NATIVE"] == ordinary
    restore = next(step for step in recipe if step.get("uses") == "./.github/actions/restore-compiler-state")
    condition = " ".join(restore["if"].split())
    assert ordinary.removeprefix("${{ ").removesuffix(" }}") in condition
    save = next(step for step in job["steps"] if step.get("uses") == "./.github/actions/save-compiler-state")
    assert restore["with"]["directory"] == save["with"]["directory"] == str(rust_test_state.DEBUG)

    windows = warm["pull-request-windows-test-state"]
    reader = next(
        step
        for step in composite_action_steps("ci-job-windows-native-tests")
        if step.get("uses") == "./.github/actions/restore-compiler-state"
    )
    assert reader["if"].endswith("env.HOL_GUARD_CI_FAST_NATIVE == 'true'")
    save = next(step for step in windows["steps"] if step.get("uses") == "./.github/actions/save-compiler-state")
    assert reader["with"] == {
        **{key: value.replace("matrix.suite", "inputs.suite") for key, value in save["with"].items()},
        "dependency-cache": "true",
    }


@pytest.mark.parametrize(
    ("check", "partition"),
    [
        ("test-core", "core"),
        ("test-command-2", "command"),
        ("test-command-programs-1", "command"),
        ("test-runtime-1", "runtime"),
        ("test-runtime", "runtime"),
    ],
)
def test_each_check_compiles_its_own_partition(check: str, partition: str) -> None:
    commands = rust_test_state.build_commands(check)
    assert commands
    for command in commands:
        assert "--no-run" in command
        assert set(rust_test_state.PACKAGES[partition]) <= set(command)


@pytest.mark.parametrize("check", ["test-runtime", "test-runtime-programs", "test-command"])
def test_a_whole_package_builds_its_programs_before_its_unit_tests(check: str) -> None:
    # The library and its unit tests must never be in the compiler together.
    programs, everything = rust_test_state.build_commands(check)
    assert "--test" in programs and not {"--lib", "--all-targets"} & set(programs)
    assert "--all-targets" in everything


def test_a_failed_build_stops_before_the_next_one(tmp_path: Path, monkeypatch) -> None:
    built: list[Any] = []

    def refuse(command, _root, environment) -> Outcome:
        built.append(command)
        assert environment["HOL_GUARD_CI_RUNTIME_THREADS"] == "true"
        return Outcome(101, rejected=True)

    monkeypatch.setattr(rust_test_state, "build_from_state", refuse)
    assert rust_test_state.build("test-runtime", tmp_path, {}) == (101, {})
    assert len(built) == 1


def test_an_unknown_check_is_refused() -> None:
    with pytest.raises(ValueError, match="unsupported"):
        rust_test_state.build_commands("clippy")


@pytest.mark.parametrize(
    ("outcome", "code", "incremental", "built", "kept"),
    [
        (Outcome(0), 0, "1", "true", True),
        (Outcome(101, rejected=True), 101, None, None, True),
        (Outcome(101), 0, "0", None, False),
    ],
)
def test_later_steps_learn_how_the_tests_were_built(
    tmp_path: Path, monkeypatch, outcome: Outcome, code: int, incremental: str | None, built: str | None, kept: bool
) -> None:
    profile = _state(tmp_path / rust_test_state.DEBUG)
    monkeypatch.setattr(rust_test_state, "build_from_state", lambda *_arguments: outcome)
    result, settings = rust_test_state.build("test-core", tmp_path, {})
    assert result == code
    assert settings.get("CARGO_INCREMENTAL") == incremental
    assert settings.get("HOL_GUARD_CI_TESTS_BUILT") == built
    # Later steps have to repeat the setting, or Cargo compiles the tests again.
    assert ("CARGO_PROFILE_TEST_CODEGEN_UNITS" in settings) is (built == "true")
    # A later build from nothing may compile the runtime's two largest crates
    # side by side, where extra threads exhaust the runner's memory.
    assert "HOL_GUARD_CI_RUNTIME_THREADS" not in settings
    assert (profile / "incremental").exists() is kept


def test_the_ci_scripts_start_without_the_repository_on_the_path() -> None:
    import subprocess

    scripts = ("compiler_state.py", "rust_test_state.py", "fast_native_runtime.py", "windows_native_tests.py")
    for script in (*scripts, "artifact_download.py", "source_ids.py"):
        subprocess.run([sys.executable, str(ROOT / "scripts/ci" / script), "--help"], check=True, capture_output=True)
