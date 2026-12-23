"""The pure YAML workflow-policy gate, without runtime-dependent test fixtures.

Use only for the two files below. All ordinary pytest runs keep their conftest
and its runtime fixtures. These policy tests do not import HOL Guard.
"""

from __future__ import annotations

import os
from contextlib import ExitStack
from pathlib import Path

import pytest

from tests.guard_test_invariants import invariant_markers_for_nodeid
from tests.home_isolation import isolate_user_home
from tests.outbound_network_guard import outbound_network_attempts

_ROOT = Path(__file__).resolve().parents[1]
_FILES = frozenset(
    {
        _ROOT / "tests/test_privileged_workflow_policy.py",
        _ROOT / "tests/test_workflow_token_permissions.py",
    }
)
_network_guard = ExitStack()


def pytest_configure(config: pytest.Config) -> None:
    # Reject anything else before test imports. Full-suite fixtures are not
    # installed here; selecting an additional file must never silently use it.
    files = [Path(arg).resolve() for arg in config.args]
    if not config.getoption("noconftest") or len(files) != len(_FILES) or set(files) != _FILES:
        raise pytest.UsageError("Workflow policy isolation requires precisely both policy test files and --noconftest")
    config.addinivalue_line(
        "markers",
        "native_route_unpinned: exercise the real route transport, skipping the default-off route pinning",
    )
    isolate_user_home()
    os.environ["HOL_GUARD_TEST_DISABLE_BROWSER_OPEN"] = "1"
    os.environ.pop("HOL_GUARD_TEST_ALLOW_BROWSER_OPEN", None)
    os.environ["HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY"] = "1"


def pytest_sessionstart(session: pytest.Session) -> None:
    _network_guard.enter_context(outbound_network_attempts())


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    _network_guard.close()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        for marker in invariant_markers_for_nodeid(item.nodeid):
            item.add_marker(marker)
        if os.environ.get("GUARD_FAULT_INJECTION") != "1" and item.get_closest_marker("fault_injection") is not None:
            item.add_marker(pytest.mark.skip(reason="requires GUARD_FAULT_INJECTION=1"))


def pytest_collection_finish(session: pytest.Session) -> None:
    if {item.path.resolve() for item in session.items} != _FILES:
        raise pytest.UsageError("Workflow policy isolation collected an unexpected set of test files")
