"""Finite host observations for the native ten-point code quality projection.

Python retains its exact syntax readers and two independent file walks. Only
ordered finding kinds and local slot indices are passed to the selected runtime.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from ..models import CheckResult
from . import code_quality
from .category_native import CheckContract, NativeCategoryValidationError, run_native_category

_CONTRACTS = (
    CheckContract("No eval or Function constructor", 5, {"DANGEROUS_DYNAMIC_EXECUTION": "high"}),
    CheckContract("No shell injection patterns", 5, {"SHELL_INJECTION_PATTERN": "high"}),
)


def _facts(dynamic: Sequence[tuple[str, bool]], shell: Sequence[str]) -> tuple[dict[str, object], tuple[str, ...]]:
    labels: dict[str, int] = {}

    def slot(label: str) -> int:
        return labels.setdefault(label, len(labels))

    # A historical dynamic finding's file_path stops at the first colon,
    # unlike its full description and the separate shell-injection check.
    rows = [
        {"display_slot": slot(path), "path_slot": slot(path.split(":", 1)[0]), "constructor": constructor}
        for path, constructor in dynamic
    ]
    shell_slots = [slot(path) for path in shell]
    return {"dynamic": rows, "shell": shell_slots}, tuple(labels)


def _validate_dynamic(check: CheckResult, dynamic: Sequence[tuple[str, bool]]) -> bool:
    entries = [f"{path}: {'new Function()' if constructor else 'eval()'}" for path, constructor in dynamic]
    message = f"Found: {', '.join(entries[:3])}" if entries else "No eval() or new Function() usage detected"
    if check.message != message or len(check.findings) != len(entries):
        return False
    return all(
        finding.file_path == path.split(":", 1)[0]
        and finding.description == f"{entry} uses eval() or new Function()."
        and finding.title == "Dynamic code execution detected"
        and finding.remediation == "Remove dynamic code evaluation and replace it with explicit control flow."
        for finding, entry, (path, _) in zip(check.findings, entries, dynamic, strict=True)
    )


def _validate_shell(check: CheckResult, shell: Sequence[str]) -> bool:
    message = f"Shell injection patterns in: {', '.join(shell)}" if shell else "No shell injection patterns detected"
    if check.message != message or len(check.findings) != len(shell):
        return False
    return all(
        finding.file_path == path
        and finding.description == f"{path} interpolates untrusted values into a shell execution call."
        and finding.title == "Potential shell injection pattern detected"
        and finding.remediation
        == "Pass arguments as structured arrays and validate user-controlled input before execution."
        for finding, path in zip(check.findings, shell, strict=True)
    )


def native_code_quality_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    captured: list[tuple[list[tuple[str, bool]], list[str]]] = []

    def prepare() -> tuple[dict[str, object], tuple[str, ...]]:
        if captured:
            raise NativeCategoryValidationError("Repeated code quality observation.")
        # These are intentionally distinct walks and reads, in existing order.
        dynamic, shell = code_quality._observe_eval(plugin_dir), code_quality._observe_shell(plugin_dir)
        captured.append((dynamic, shell))
        return _facts(dynamic, shell)

    def standalone() -> tuple[CheckResult, ...]:
        if not captured:
            return code_quality.check_no_eval(plugin_dir), code_quality.check_no_shell_injection(plugin_dir)
        dynamic, shell = captured[0]
        return code_quality._project_eval(dynamic), code_quality._project_shell(shell)

    result = run_native_category(
        "code-quality",
        prepare,
        standalone,
        _CONTRACTS,
        allow_captured_fallback=True,
        require_dispatch_for_bounded_request=True,
    )
    # Exact observed ordered labels and fixed text bind the native result.
    if captured and (
        len(captured) != 1
        or not _validate_dynamic(result[0], captured[0][0])
        or not _validate_shell(result[1], captured[0][1])
    ):
        raise NativeCategoryValidationError("Invalid native code quality finding projection.")
    return result
