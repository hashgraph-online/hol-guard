"""Assemble native Claude shared-category receipts without re-observing files."""

from copy import deepcopy
from dataclasses import replace

from .category_native import NativeCategoryValidationError, _decode
from .category_page import category_transport, compact_facts

_GROUPS = 256
_FACTS = 16000


def _invalid():
    return NativeCategoryValidationError("Invalid native Claude category slice.")


def _fact_count(package):
    components = package["components"]
    return (
        6
        + len(package["paths"])
        + len(package["plugins_strict"] or [])
        + (1 + len(components["hooks"]) + len(components["skills"]) if components is not None else 0)
    )


def _groups(packages):
    group, total = [], 0
    for package in packages:
        size = _fact_count(package)
        if group and (len(group) == _GROUPS or total + size > _FACTS):
            yield group
            group, total = [], 0
        group.append(package)
        total += size
    if group:
        yield group


def _localize(packages, slots):
    local, indices = [], {}

    def slot(row, key):
        old = row[key]
        if old is None:
            return
        if old not in indices:
            indices[old] = len(local)
            local.append(slots[old])
        row[key] = indices[old]

    rows = deepcopy(packages)
    for row in rows:
        slot(row, "manifest_location")
        slot(row, "marketplace_location")
        if row["entry"] is not None:
            slot(row["entry"], "location")
            slot(row["entry"], "conflicts")
        if row["components"] is not None:
            comp = row["components"]
            slot(comp, "default_location")
            for item in (*comp["hooks"], *comp["skills"]):
                slot(item, "location")
    return rows, tuple(local)


def _summary(project, parts):
    while len(parts) > _GROUPS:
        parts = [_summary(project, parts[i : i + _GROUPS]) for i in range(0, len(parts), _GROUPS)]
    rows = project("claude-shared-summary", parts, ())
    if len(rows) != 1 or rows[0].keys() != {"summary", "findings"} or rows[0]["findings"] != []:
        raise _invalid()
    value = rows[0]["summary"]
    if (
        not isinstance(value, dict)
        or value.keys() != {"count", "failures", "header"}
        or value["count"] != sum(part["count"] for part in parts)
        or value["failures"] != sum(part["failures"] for part in parts)
        or not isinstance(value["header"], dict)
    ):
        raise _invalid()
    return value


def project_shared(facts, slots, contracts):
    project = category_transport()
    headers = [[] for _ in contracts]
    findings = [[] for _ in contracts]
    seen = [set() for _ in contracts]

    def add(i, check, count, failed, header):
        headers[i].append({"count": count, "failures": failed, "header": header})
        for finding in check.findings:
            if finding not in seen[i]:
                seen[i].add(finding)
                findings[i].append(finding)

    for group in _groups(facts["packages"]):
        if len(group) == 1 and _fact_count(group[0]) > _FACTS:
            from .claude_package_chunked import project_package

            for i, check in enumerate(project_package(group[0], slots, contracts, project=project)):
                header = {
                    k: getattr(check, k)
                    for k in ("name", "passed", "points", "max_points", "message", "applicable", "completed")
                }
                add(i, check, 1, int(not check.passed), header)
            continue
        local_rows, local_slots = _localize(group, slots)
        rows = project(
            "claude-shared-chunk", compact_facts("claude", {"shared": True, "packages": local_rows}), local_slots
        )
        if len(rows) != len(contracts):
            raise _invalid()
        for i, (row, contract) in enumerate(zip(rows, contracts, strict=True)):
            count, failed = row.pop("chunk_count", None), row.pop("chunk_failures", None)
            if type(count) is not int or count != len(group) or type(failed) is not int or not 0 <= failed <= count:
                raise _invalid()
            check = _decode(row, "claude", local_slots, contract)
            if check.passed != (failed == 0):
                raise _invalid()
            header = {k: v for k, v in row.items() if k != "findings"}
            add(i, check, count, failed, header)
    checks = []
    for i, contract in enumerate(contracts):
        meta = _summary(project, headers[i])
        row = {**meta["header"], "findings": []}
        header_contract = replace(
            contract,
            expected_passed=meta["failures"] == 0,
            completed=row["completed"],
            incomplete_rules=frozenset(),
            applicable=bool(findings[i]) if contract.applicable is None else contract.applicable,
        )
        check = _decode(row, "claude", (), header_contract)
        checks.append(replace(check, findings=tuple(findings[i])))
    return tuple(checks)
