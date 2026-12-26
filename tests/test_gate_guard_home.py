"""The native gates never run on a Guard home that claims a port one of their cases uses."""

from __future__ import annotations

from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from tests.benign_fp_gate_fixture import build_fixture
from tests.gate_guard_home import candidate_ports, case_ports, gate_guard_home


@pytest.mark.parametrize(("name", "start"), [("gate-14", 5152), ("gate-39", 5776)])
def test_the_candidate_ports_are_the_ones_the_runtime_refuses(name: str, start: int) -> None:
    # `the_candidate_window_is_the_one_the_gate_fixtures_avoid` pins the same homes in Rust.
    ports = [4781 + (start - 4781 + step) % 1000 for step in range(25)]
    assert candidate_ports(PurePosixPath(f"/synthetic/{name}/guard-home")) == frozenset(ports)


def test_a_windows_home_is_hashed_as_the_runtime_spells_it() -> None:
    share = candidate_ports(PureWindowsPath(r"\\server\share\fixture-108\guard-home"))
    assert share == frozenset(range(5172, 5197))
    assert share == candidate_ports(PureWindowsPath(r"\\?\UNC\server\share\fixture-108\guard-home"))
    drive = candidate_ports(PureWindowsPath(r"C:\synthetic\guard-home"))
    assert drive == candidate_ports(PureWindowsPath(r"\\?\C:\synthetic\guard-home"))


def test_a_home_that_is_not_unicode_is_refused() -> None:
    with pytest.raises(UnicodeEncodeError):
        candidate_ports(PurePosixPath("/synthetic/\udcff/guard-home"))


def test_every_home_the_gate_can_pick_leaves_its_cases_alone() -> None:
    assert 5173 in case_ports()
    roots = [Path(f"/synthetic/gate-{number}") for number in range(400)]
    assert any(5173 in candidate_ports(root / "guard-home") for root in roots)
    for root in roots:
        assert case_ports().isdisjoint(candidate_ports(gate_guard_home(root)))


def test_the_gate_fixture_uses_the_picked_home(tmp_path: Path) -> None:
    roots = (tmp_path.resolve() / f"gate-{number}" for number in range(1000))
    root = next(root for root in roots if 5173 in candidate_ports(root / "guard-home"))
    fixture = build_fixture(root)
    try:
        assert 5173 not in candidate_ports(fixture.guard_home)
    finally:
        fixture.cleanup()
