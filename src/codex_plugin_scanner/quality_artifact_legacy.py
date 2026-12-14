"""Legacy verification summaries for packages without the native feature."""

from __future__ import annotations

import json
from functools import cache
from importlib.resources import files
from typing import cast

from .verification_case import VerificationResult


class VerificationSummaryContractError(RuntimeError):
    """The installed verification labels contract could not be read."""


@cache
def public_labels() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    resource = (
        files("codex_plugin_scanner")
        .joinpath("guard")
        .joinpath("contracts")
        .joinpath("submit-quality-public-labels.v1.json")
    )
    try:
        value = cast(object, json.loads(resource.read_text(encoding="utf-8")))
    except (OSError, ValueError, RecursionError) as error:
        raise VerificationSummaryContractError() from error
    if not isinstance(value, dict):
        raise VerificationSummaryContractError()
    contract = cast(dict[str, object], value)
    if (
        contract.keys() != {"schema", "check_names", "stdio_checks", "transports"}
        or contract["schema"] != "guard.submit-quality-public-labels.v1"
    ):
        raise VerificationSummaryContractError()

    def labels(key: str) -> frozenset[str]:
        items = contract[key]
        if not isinstance(items, list):
            raise VerificationSummaryContractError()
        entries = cast(list[object], items)
        if not all(isinstance(item, str) and item for item in entries):
            raise VerificationSummaryContractError()
        result = frozenset(cast(list[str], entries))
        if not result or len(result) != len(entries):
            raise VerificationSummaryContractError()
        return result

    return labels("check_names"), labels("stdio_checks"), labels("transports")


def legacy_shareable_verification(verification: VerificationResult) -> dict[str, object]:
    """Project outcomes without embedding a local verification transcript."""

    return {
        "verify_pass": verification.verify_pass,
        "workspace": ".",
        "cases": [
            {
                "component": case.component,
                "name": shareable_check_name(case.name, f"{case.component} {case.classification}"),
                "passed": case.passed,
                "message": "",
                "classification": case.classification,
            }
            for case in verification.cases
        ],
        "traces": [
            {
                "component": trace.component,
                "transport": shareable_transport(trace.transport),
                "returncode": trace.returncode,
                "timed_out": trace.timed_out,
            }
            for trace in verification.traces
        ],
    }


def shareable_check_name(name: str, fallback: str) -> str:
    check_names, stdio_checks, _ = public_labels()
    if name in check_names:
        return name
    category, separator, _ = name.partition(":")
    return category if separator and category in stdio_checks else fallback


def shareable_transport(transport: str | None) -> str | None:
    return transport if transport in public_labels()[2] else None
