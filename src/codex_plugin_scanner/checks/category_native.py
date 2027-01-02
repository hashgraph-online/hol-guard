"""Bound, finite-facts transport for native scanner ecosystem categories.

The caller keeps original labels and source observations. Only finite facts and
opaque slot indices reach the selected runtime; no repository contents, paths,
or arbitrary error text cross this boundary.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace

from ..guard.mdm.runtime_request import runtime_answer
from ..models import CheckResult
from .manifest_native import NativeManifestValidationError
from .manifest_native import _check as decode_check

_HYGIENE_CATEGORIES = frozenset({"best-practices", "operational-security", "codex-hygiene"})
_REQUEST_SCHEMA = "guard-scanner-category-request.v1"
_RESULT_SCHEMA = "guard-scanner-category-result.v1"
_REQUEST_LIMIT = 512 * 1024
_RESULT_LIMIT = 2 * 1024 * 1024
_MAX_SLOTS = 16384
_SLOT_PREFIX = "__hol_scanner_slot_"
_SLOT = re.compile(r"__hol_scanner_slot_(0|[1-9][0-9]{0,5})__")
_CATEGORIES = frozenset({"claude", "gemini", "marketplace", "code-quality", "kimi", "opencode"})


@dataclass(frozen=True, slots=True)
class CheckContract:
    name: str
    max_points: int
    rules: Mapping[str, str]
    completed: bool = True
    finding_category: str | None = None
    applicable: bool | None = True
    incomplete_rules: frozenset[str] = frozenset()
    expected_passed: bool | None = None
    expected_lines: tuple[int | None, ...] | None = None


class NativeCategoryValidationError(NativeManifestValidationError):
    """A selected category runtime did not return a bound finite result."""


def _invalid() -> NativeCategoryValidationError:
    return NativeCategoryValidationError("Invalid native scanner category result.")


def _render(value: object, slots: Sequence[str], *, path: bool = False) -> str:
    if not isinstance(value, str):
        raise _invalid()
    if path and _SLOT.fullmatch(value) is None:
        raise _invalid()
    # Examine the native template, never the locally substituted text. A
    # literal slot spelling in a repository label is ordinary local text.
    if value.count(_SLOT_PREFIX) != len(list(_SLOT.finditer(value))):
        raise _invalid()

    def substitute(match: re.Match[str]) -> str:
        index = int(match[1])
        if index >= len(slots):
            raise _invalid()
        return slots[index]

    return _SLOT.sub(substitute, value)


def _decode(value: object, category: str, slots: Sequence[str], contract: CheckContract) -> CheckResult:
    if not isinstance(value, dict) or not isinstance(value.get("findings"), list):
        raise _invalid()
    row = dict(value)
    row["message"] = _render(row.get("message"), slots)
    findings = []
    lines = contract.expected_lines
    if lines is not None and len(lines) != len(row["findings"]):
        raise _invalid()
    for index, raw in enumerate(row["findings"]):
        if not isinstance(raw, dict):
            raise _invalid()
        item = dict(raw)
        if lines is not None:
            line = item.get("line_number")
            expected = lines[index]
            if "line_number" not in item or type(line) is not type(expected) or line != expected:
                raise _invalid()
            item["line_number"] = None
        for field in ("title", "description", "remediation", "file_path"):
            item[field] = _render(item.get(field), slots, path=field == "file_path")
        findings.append(item)
    row["findings"] = findings
    try:
        check = decode_check(row)
    except NativeManifestValidationError as error:
        raise _invalid() from error
    if lines is not None:
        check = replace(
            check,
            findings=tuple(
                replace(finding, line_number=line) for finding, line in zip(check.findings, lines, strict=True)
            ),
        )
    applicable = bool(check.findings) if contract.applicable is None else contract.applicable
    completed = (
        not any(item.rule_id in contract.incomplete_rules for item in check.findings)
        if contract.incomplete_rules
        else contract.completed
    )
    if (
        check.name != contract.name
        or check.applicable != applicable
        or check.completed != completed
        or check.max_points != (contract.max_points if check.applicable else 0)
        or check.points != (check.max_points if check.passed else 0)
        or check.passed != (not check.findings if contract.expected_passed is None else contract.expected_passed)
        or (not check.applicable and (not check.passed or check.findings))
        or any(
            item.category != (contract.finding_category or category)
            or item.source != "native"
            or contract.rules.get(item.rule_id) != item.severity.value
            for item in check.findings
        )
    ):
        raise _invalid()
    return check


def run_native_category(
    category: str,
    prepare: Callable[[], tuple[dict[str, object], Sequence[str]] | None],
    legacy: Callable[[], tuple[CheckResult, ...]],
    contracts: tuple[CheckContract, ...] | Callable[[], tuple[CheckContract, ...]],
    *,
    allow_captured_fallback: bool = False,
    require_dispatch_for_bounded_request: bool = False,
) -> tuple[CheckResult, ...]:
    """Project one complete observed category, or reuse the original route.

    prepare runs only for the selected compatible runtime. The caller's legacy
    closure uses its captured observations if a pre-dispatch bound or the
    explicit, request-bound native output limit refuses projection. With
    require_dispatch_for_bounded_request, a prepared and bound request that
    never dispatches is a failure, not a bound refusal. The status and native
    process each get five seconds; time spent observing files does not spend
    either budget.
    """
    if category not in _CATEGORIES and category not in _HYGIENE_CATEGORIES:
        raise ValueError("Unknown scanner category.")
    deadline = time.monotonic() + 5.0
    dispatched = False
    captured = False
    binding: str | None = None
    slots: tuple[str, ...] = ()

    def request() -> str | None:
        nonlocal binding, slots, captured
        prepared = prepare()
        if prepared is None:
            return None
        captured = True
        facts, local_slots = prepared
        slots = tuple(local_slots)
        if len(slots) > _MAX_SLOTS or not all(isinstance(slot, str) for slot in slots):
            return None
        wire = json.dumps(
            {"schema": _REQUEST_SCHEMA, "category": category, "slot_count": len(slots), "facts": facts},
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        )
        if len(wire) > _REQUEST_LIMIT:
            return None
        binding = hashlib.sha256(wire.encode("ascii")).hexdigest()
        return wire

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    # A scanner walk may take longer than the runtime command. For the strict
    # prepared-request route, bound status and child execution separately from
    # the original observations. Existing categories keep their deadline.
    response = runtime_answer(
        f"native-scanner-{category}-category-v1",
        "scanner-category-validation",
        request,
        output_limit=_RESULT_LIMIT + 1,
        deadline=None if require_dispatch_for_bounded_request else deadline,
        timeout_seconds=5.0 if require_dispatch_for_bounded_request else None,
        status_timeout_seconds=5.0 if require_dispatch_for_bounded_request else 10.0,
        on_dispatch=mark_dispatched,
        bounded_input=True,
        reject_duplicate_reply_keys=True,
    )
    if response is None:
        if (
            dispatched
            or (captured and not allow_captured_fallback)
            or (require_dispatch_for_bounded_request and binding is not None)
        ):
            raise NativeCategoryValidationError("The selected runtime did not return category checks.")
        return legacy()
    if binding is None or not dispatched:
        raise _invalid()
    header = {"schema": _RESULT_SCHEMA, "category": category, "request_sha256": binding}
    if response == {**header, "result": "output_limit"}:
        if not allow_captured_fallback:
            raise NativeCategoryValidationError("Native category output limit exceeded.")
        return legacy()
    checks = response.get("checks")
    selected_contracts = contracts() if callable(contracts) else contracts
    if (
        response.keys() != {*header, "checks"}
        or any(response.get(key) != expected for key, expected in header.items())
        or not isinstance(checks, list)
        or len(checks) != len(selected_contracts)
    ):
        raise _invalid()
    return tuple(
        _decode(row, category, slots, contract) for row, contract in zip(checks, selected_contracts, strict=True)
    )

