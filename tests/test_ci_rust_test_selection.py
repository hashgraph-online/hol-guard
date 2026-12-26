"""The required Rust checks must together run every test of every package once."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

import pytest

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 compatibility
    import tomli as tomllib  # type: ignore[no-redef]

from scripts.ci import rust_test_selection
from scripts.ci.rust_test_selection import (
    EVERYTHING,
    LIBRARY,
    PROGRAMS,
    RUNTIME_PROGRAM_MODULES,
    SELECTIONS,
    Selection,
    selection,
)
from tests.support.ci_workflow import load_ci_workflow

ROOT = Path(__file__).resolve().parents[1]
CRATES = ROOT / "rust/crates"
# Names main's warm workflow compiles whole packages under. No job runs them.
BUILD_ONLY = {"test-command", "test-runtime"}


def _required() -> dict[str, Selection]:
    return {check: chosen for check, chosen in SELECTIONS.items() if check not in BUILD_ONLY}


def test_the_matrix_starts_exactly_the_checks_the_selection_knows() -> None:
    jobs = load_ci_workflow()["jobs"]
    started = [
        check
        for job in ("native-workspace", "native-workspace-runtime")
        for check in jobs[job]["strategy"]["matrix"]["check"]
    ]
    assert len(started) == len(set(started))
    assert set(started) == {*_required(), "clippy"}


def test_every_share_of_every_filter_runs_and_the_filters_are_opposites() -> None:
    shares: dict[tuple[str, str], list[str]] = defaultdict(list)
    for chosen in _required().values():
        shares[chosen.partition, chosen.tests].append(chosen.share)
    for numbered in shares.values():
        count = len(numbered)
        assert numbered == ([""] if count == 1 else [f"{index}/{count}" for index in range(1, count + 1)])
    filters: dict[str, set[str]] = defaultdict(set)
    for partition, tests in shares:
        filters[partition].add(tests)
    assert filters.pop("core") == {""}
    assert set(filters) == {"command", "runtime"}
    for tests in filters.values():
        library = min(tests, key=len)
        assert tests == {library, f"!({library})"}


def test_each_check_compiles_every_target_its_filter_can_pick() -> None:
    for check, chosen in _required().items():
        targets = chosen.builds[-1]
        if chosen.tests.startswith("kind(lib)"):
            assert targets == LIBRARY, check
        elif chosen.partition == "command":
            # This filter excludes the unit tests, which are all it leaves out.
            assert (chosen.tests, targets) == ("!(kind(lib))", PROGRAMS), check
        else:
            assert targets == EVERYTHING, check


def test_no_crate_has_a_bench_target_that_the_program_checks_would_miss() -> None:
    for crate in CRATES.iterdir():
        manifest = crate / "Cargo.toml"
        if manifest.is_file():
            assert "bench" not in tomllib.loads(manifest.read_text(encoding="utf-8")), crate.name
            assert not (crate / "benches").exists(), crate.name


def test_unit_tests_that_start_the_built_runtime_run_where_it_is_built() -> None:
    source = CRATES / "guard-runtime/src"
    users = {
        path.name
        for path in source.rglob("*.rs")
        if re.search(r"\b(?:use_)?built_runtime\(\)|CARGO_BIN_EXE_", path.read_text(encoding="utf-8"))
    }
    # A new user belongs in RUNTIME_PROGRAM_MODULES: the library checks compile
    # no program, so its tests would fail there.
    assert users == {
        "contained_overlay_box_live_tests.rs",
        "contained_overlay_box_tests.rs",
        "contained_pin_check_tests.rs",
        "contained_pin_check_box_tests.rs",
        "contained_workspace_sink_launcher.rs",
        "contained_workspace_sink_entry_run_tests.rs",
    }
    assert RUNTIME_PROGRAM_MODULES == (
        "contained_overlay_box",
        "contained_pin_check",
        "contained_workspace_sink::wrapper::entry_run_tests",
    )


@pytest.mark.parametrize("check", ["clippy", "test-command-3", "test-runtime-7", "core", ""])
def test_an_unknown_check_is_refused(check: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError, match="unsupported"):
        selection(check)
    assert rust_test_selection.main(["--check", check]) == 64
    assert capsys.readouterr().out == ""


def test_an_archive_run_names_no_targets() -> None:
    for check, chosen in _required().items():
        archived = chosen.run_arguments(archived=True)
        assert archived == chosen.run_arguments(archived=False)[-len(archived) :] if archived else True, check
        assert not {"--package", "--workspace", "--lib", "--bins", "--all-targets"} & set(archived), check
