"""Collect an ordered native Gemini scan without a whole-input row cap."""

from dataclasses import replace

from .category_native import NativeCategoryValidationError, _decode
from .category_page import category_transport, compact_facts

_ROWS = 512


def _invalid():
    return NativeCategoryValidationError("Invalid native Gemini category slice.")


def _one(project, category, facts, slots):
    rows = project(category, facts, slots)
    if len(rows) != 1 or not isinstance(rows[0], dict):
        raise _invalid()
    return rows[0]


def _slices(project, section, validity, slots, contract):
    findings, samples = [], []
    for offset in range(0, len(validity), _ROWS):
        values = validity[offset : offset + _ROWS]
        local = slots[:4] + slots[4 + offset : 4 + offset + len(values)] if section == "commands" else slots[:4]
        result = _one(
            project,
            "gemini-chunk",
            {"section": section, "offset": offset, "total": len(validity), "valid": values},
            local,
        )
        if (
            result.keys() != {"offset", "next", "total", "sample", "check", "findings"}
            or result["offset"] != offset
            or result["next"] != offset + len(values)
            or result["total"] != len(validity)
            or result["findings"] != []
            or not isinstance(result["sample"], list)
            or len(result["sample"]) > 3
        ):
            raise _invalid()
        check = _decode(result["check"], "gemini", local, replace(contract, applicable=True))
        positions = result["sample"]
        if section == "commands":
            if (
                any(type(i) is not int or not 0 <= i < len(values) for i in positions)
                or positions != sorted(set(positions))
                or len(positions) != min(3, len(check.findings))
                or [local[4 + i] for i in positions] != [f.file_path for f in check.findings[:3]]
            ):
                raise _invalid()
            samples.extend(local[4 + i] for i in positions[: max(0, 3 - len(samples))])
        elif positions:
            raise _invalid()
        findings.extend(check.findings)
    header = _one(
        project, "gemini-summary", {"section": section, "total": len(validity), "failed": len(findings)}, tuple(samples)
    )
    decoded = _decode(header, "gemini", tuple(samples), replace(contract, expected_passed=not findings))
    return replace(decoded, findings=tuple(findings))


def project_chunked(facts, slots, contracts):
    project = category_transport()
    base_facts = {**facts, "command_valid": [], "transport_hardened": []}
    rows = project("gemini", compact_facts("gemini", base_facts), slots[:4])
    if len(rows) != len(contracts):
        raise _invalid()
    result = []
    for index, (row, contract) in enumerate(zip(rows, contracts, strict=True)):
        if index == 1:
            check = _slices(project, "commands", facts["command_valid"], slots, contract)
        elif index == len(contracts) - 1 and facts["mcp"] == "object":
            check = _slices(project, "transport", facts["transport_hardened"], slots, contract)
        else:
            check = _decode(row, "gemini", slots[:4], contract)
        result.append(check)
    return tuple(result)
