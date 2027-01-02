"""Direct native scanner observation tests, without a Python decision path."""

import time
from pathlib import Path

from codex_plugin_scanner.checks.security_failures import ScanBudgetExceededError
from codex_plugin_scanner.checks.security_transport import select
from codex_plugin_scanner.checks.security_wire import SecurityReceipt, file_result, request_for_file


def receipt(path: Path, content: str, *, declared: bool = False) -> SecurityReceipt:
    runtime = select(deadline=time.monotonic() + 20.0)
    wire = request_for_file(path, content, declared=declared)
    assert wire is not None
    deadline = time.monotonic() + 60.0
    return file_result(lambda raw: runtime.call(raw, deadline=deadline), wire, content)


def first_hardcoded_secret_line(path: Path, content: str) -> int | None:
    result = receipt(path, content)
    if result["literal_budget"] or result["runtime_budget"]:
        raise ScanBudgetExceededError("Native static scanner match budget")
    return result["literal"]
