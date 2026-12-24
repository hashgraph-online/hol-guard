"""Collecting in several processes finds exactly what one process finds."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.ci import parallel_collection as collection

MARKED = """import pytest

@pytest.mark.slow
@pytest.mark.parametrize("value", ["a", "b"])
def test_marked(value):
    pass
"""


@pytest.fixture
def suite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(collection, "require_invariants", lambda node_ids: None)
    tests = tmp_path / "tests"
    (tests / "nested").mkdir(parents=True)
    (tmp_path / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\npython_files = ['test_*.py']\nmarkers = ['slow: slow']\n"
    )
    for name in ("one", "two", "three"):
        (tests / f"test_{name}.py").write_text(f"def test_{name}():\n    pass\n")
    (tests / "nested" / "test_marked.py").write_text(MARKED)
    (tests / "helper.py").write_text("raise RuntimeError('not a test file')\n")
    return tmp_path


def test_every_worker_count_collects_the_same_tests_and_markers(suite: Path) -> None:
    single = collection.collect_markers(suite, workers=1)
    assert len(single) == 5
    assert single["tests/nested/test_marked.py::test_marked[a]"] == ("parametrize", "slow")
    assert collection.collect_markers(suite, workers=3) == single


def test_a_process_may_own_only_files_without_tests(suite: Path) -> None:
    single = collection.collect_markers(suite, workers=1)
    (suite / "tests" / "test_empty.py").write_text("VALUE = 1\n" * 500)
    assert collection.collect_markers(suite, workers=5) == single


def test_a_file_that_does_not_import_fails_the_collection(suite: Path) -> None:
    (suite / "tests" / "test_broken.py").write_text("import a_module_that_does_not_exist\n")
    with pytest.raises(RuntimeError, match="a_module_that_does_not_exist"):
        collection.collect_markers(suite, workers=2)


def test_a_file_no_process_owns_cannot_go_missing(suite: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    found = collection.discover_test_files(suite)
    monkeypatch.setattr(collection, "discover_test_files", lambda root: [path for path in found if "two" not in path])
    with pytest.raises(RuntimeError, match=r"in two processes: tests/test_two\.py::test_two"):
        collection.collect_markers(suite, workers=2)


def test_every_file_is_given_to_one_process(suite: Path) -> None:
    files = collection.discover_test_files(suite)
    assert "tests/helper.py" not in files
    groups = collection.split_files(suite, files, 3)
    assert len(groups) == 3
    assert sorted(path for group in groups for path in group) == files
    assert len(collection.split_files(suite, files, 99)) == len(files)


def test_nothing_collected_and_missing_invariants_fail() -> None:
    with pytest.raises(RuntimeError, match="no tests"):
        collection.merge_markers([{}, {}])
    with pytest.raises(RuntimeError, match="invariants are missing"):
        collection.require_invariants(["tests/test_other.py::test_other"])


def test_the_real_suite_keeps_its_invariants() -> None:
    from tests.guard_test_invariants import TEST_INVARIANTS

    collection.require_invariants([f"{invariant.selector}[case]" for invariant in TEST_INVARIANTS])
