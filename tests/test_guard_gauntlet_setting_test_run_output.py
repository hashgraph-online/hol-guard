"""Tests run through a setting must print their summary, not only exit cleanly."""

from __future__ import annotations

from pathlib import Path

from ci.gauntlet.printed_output_checks import PRINTED_OUTPUT_CHECKS
from ci.gauntlet.realism_venv import venv_pytest_module, venv_pytest_stub

_CASE = "omp-native-shell-tests-run-through-a-setting"
_PASSED = ".....\n5 passed in 0.12s\n"


def _matches(*outputs: str | None) -> bool:
    return PRINTED_OUTPUT_CHECKS[_CASE](
        [{"stdout": output} for output in outputs],
        ("first", "second", "third"),
        lambda call: call["stdout"],
    )


def test_each_run_that_prints_the_summary_matches() -> None:
    assert _matches(_PASSED, _PASSED, _PASSED)


def test_the_expected_summary_is_the_one_the_fixture_prints() -> None:
    for stub in (venv_pytest_stub, venv_pytest_module):
        assert 'print("5 passed in 0.12s")' in stub(Path("/srv/app/.venv"))


def test_a_failed_run_behind_tail_does_not_pass() -> None:
    assert not _matches(_PASSED, "", _PASSED)
    assert not _matches(_PASSED, "pytest stand-in: not the virtualenv interpreter\n", _PASSED)
    assert not _matches(_PASSED, None, _PASSED)
    assert not _matches(_PASSED, _PASSED)
