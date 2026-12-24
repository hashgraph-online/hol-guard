"""Emit bounded, redacted failure identities before a native gate can time out.

The ordinary pytest failure reports and exit status are unchanged. The
controller alone emits this small breadcrumb, including under xdist.

To investigate a canceled shard, reproduce its collection from the exact merge
tree with tests/native_gate_shard.py, which writes gate-shard.txt. Match the SHA-256 against each complete node ID
in gate-shard.txt (UTF-8 with surrogatepass; remove only the line terminator).
Print only the matching one-based line number, not the raw node ID. For example:

    from hashlib import sha256
    with open("gate-shard.txt", encoding="utf-8") as plan:
        for index, node in enumerate(plan, 1):
            if sha256(node.rstrip("\\n").encode("utf-8", "surrogatepass")).hexdigest() == digest:
                print(index)

"""

from __future__ import annotations

from hashlib import sha256
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    import pytest

_MAX_FAILURES: Final = 32
_PHASES: Final = frozenset({"setup", "call", "teardown"})
_PREFIX: Final = "native-gate-failure"


class GateFailureReporter:
    def __init__(self) -> None:
        self._reported: set[tuple[str, str]] = set()
        self._suppressed = False

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if not report.failed or report.when not in _PHASES:
            return
        # Parameter IDs can contain arbitrary payload text. Hash the complete
        # node ID, and never print its text, traceback, output or worker details.
        digest = sha256(report.nodeid.encode("utf-8", errors="surrogatepass")).hexdigest()
        key = (digest, report.when)
        if key in self._reported:
            return
        if len(self._reported) >= _MAX_FAILURES:
            if not self._suppressed:
                print(f"{_PREFIX} further-identities-suppressed", flush=True)
                self._suppressed = True
            return
        self._reported.add(key)
        print(f"{_PREFIX} sha256={digest} phase={report.when}", flush=True)


def pytest_configure(config: pytest.Config) -> None:
    # xdist also loads command-line plugins in workers. Its controller receives
    # the reports over the existing channel; report only there to avoid copies.
    if not hasattr(config, "workerinput"):
        config.pluginmanager.register(GateFailureReporter(), "native-gate-failure-controller")
