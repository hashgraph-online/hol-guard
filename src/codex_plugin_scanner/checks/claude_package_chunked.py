"""Collect native per-package section receipts from one captured observation."""

from dataclasses import replace

from .category_native import NativeCategoryValidationError, _decode
from .category_page import category_transport, compact_facts

_ROWS = 512


def _invalid():
    return NativeCategoryValidationError("Invalid native Claude package slice.")


def _one(project, category, payload, slots):
    rows = project(category, payload, slots)
    if len(rows) != 1 or not isinstance(rows[0], dict):
        raise _invalid()
    return rows[0]


def _base(package):
    row = {**package, "paths": [], "plugins_strict": [] if package["plugins_strict"] is not None else None}
    if package["components"] is not None:
        row["components"] = {**package["components"], "hooks": [], "skills": [], "default_unchecked": False}
    if package["marketplace"]:
        row["root_strict_present"] = False
    return row


def _slices(package, section):
    if section == "paths":
        paths = package["paths"]
        for start in range(0, max(1, len(paths)), _ROWS):
            yield start, {**_base(package), "paths": paths[start : start + _ROWS]}
    elif section == "marketplace":
        plugins = package["plugins_strict"]
        for start in range(0, max(1, len(plugins or [])), _ROWS):
            yield (
                start,
                {
                    **_base(package),
                    "plugins_strict": plugins[start : start + _ROWS] if plugins is not None else None,
                    "root_strict_present": package["root_strict_present"] if start == 0 else False,
                },
            )
    else:
        comp = package["components"]
        hooks, skills = comp["hooks"], comp["skills"]
        total = len(hooks) + len(skills)
        for start in range(0, max(1, total), _ROWS):
            end = start + _ROWS
            yield (
                start,
                {
                    **_base(package),
                    "components": {
                        **comp,
                        "default_unchecked": comp["default_unchecked"] if start == 0 else False,
                        "hooks": hooks[start : min(end, len(hooks))],
                        "skills": skills[max(0, start - len(hooks)) : max(0, end - len(hooks))],
                    },
                },
            )


def _section(project, localize, package, slots, section, contract):
    findings, samples = [], []
    complete = True
    for offset, row in _slices(package, section):
        local, local_slots = localize([row], slots)
        receipt = _one(
            project,
            "claude-package-chunk",
            {"section": section, "offset": offset, "input": {"shared": False, "packages": local}},
            local_slots,
        )
        actual_offset = receipt.pop("offset", None)
        if type(actual_offset) is not int or actual_offset != offset:
            raise _invalid()
        sample = receipt.pop("sample", None)
        if (
            not isinstance(sample, list)
            or len(sample) > 3
            or any(v not in ("path", "pluginPath", "directory") for v in sample)
        ):
            raise _invalid()
        check = _decode(receipt, "claude", local_slots, contract)
        if (section == "paths" and len(sample) != min(3, len(check.findings))) or (section != "paths" and sample):
            raise _invalid()
        findings.extend(check.findings)
        samples.extend(sample[: max(0, 3 - len(samples))])
        complete = complete and check.completed
    summary = _one(
        project,
        "claude-package-summary",
        {
            "section": section,
            "findings": len(findings),
            "completed": complete,
            "sample": samples,
            "plugins_present": package["plugins_strict"] is not None,
        },
        (),
    )
    header_contract = replace(contract, expected_passed=not findings, completed=complete, incomplete_rules=frozenset())
    return replace(_decode(summary, "claude", (), header_contract), findings=tuple(findings))


def project_package(package, slots, contracts, *, project=None):
    from .claude_chunked import _localize

    project = category_transport() if project is None else project
    base, local_slots = _localize([_base(package)], slots)
    rows = project("claude", compact_facts("claude", {"shared": False, "packages": base}), local_slots)
    if len(rows) != len(contracts):
        raise _invalid()
    result = []
    for index, (row, contract) in enumerate(zip(rows, contracts, strict=True)):
        if index == 3:
            check = _section(project, _localize, package, slots, "paths", contract)
        elif index == 2 and package["marketplace"]:
            check = _section(project, _localize, package, slots, "marketplace", contract)
        elif index == 4:
            check = _section(project, _localize, package, slots, "components", contract)
        else:
            check = _decode(row, "claude", local_slots, contract)
        result.append(check)
    return tuple(result)
