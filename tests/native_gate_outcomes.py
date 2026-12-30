"""Require each selected Linux native gate case to finish exactly once."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Sequence


class GateOutcomes:
    def __init__(self) -> None:
        self.selected: set[str] | None = None
        self.calls: Counter[str] = Counter()
        self.invalid_plan = False
        self.xfailed = 0
        self.skipped = 0

    def select(self, ids: Sequence[str]) -> None:
        unique = set(ids)
        if len(unique) != len(ids) or (self.selected is not None and unique != self.selected):
            self.invalid_plan = True
        self.selected = unique

    @pytest.hookimpl(optionalhook=True)
    def pytest_xdist_node_collection_finished(self, ids: list[str]) -> None:
        # Workers all collect the same shard. Count their shared plan only once.
        self.select(ids)

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        if session.items:
            self.select([item.nodeid for item in session.items])

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "call" and report.skipped and hasattr(report, "wasxfail"):
            # The replay gate marks confirmed known gaps during the call.
            self.xfailed += 1
        elif report.skipped:
            self.skipped += 1
            return
        elif not report.passed or hasattr(report, "wasxfail"):
            return
        if report.when == "call":
            self.calls[report.nodeid] += 1

    def pytest_sessionfinish(self, session: pytest.Session) -> None:
        if session.exitstatus != pytest.ExitCode.OK:
            return
        expected = self.selected or set()
        missing = len(expected.difference(self.calls))
        extra = len(self.calls.keys() - expected)
        duplicates = self.calls.total() - len(self.calls)
        # Parameter IDs may contain private payloads. Emit aggregate counts only.
        print(
            f"native-gate selected={len(expected)} passed={self.calls.total() - self.xfailed} "
            f"xfailed={self.xfailed} skipped={self.skipped} missing={missing} "
            f"extra={extra} duplicates={duplicates} invalid_plan={self.invalid_plan}"
        )
        if not expected or self.invalid_plan or self.skipped or missing or extra or duplicates:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_configure(config: pytest.Config) -> None:
    if not hasattr(config, "workerinput"):
        config.pluginmanager.register(GateOutcomes(), "native-gate-outcomes-controller")
