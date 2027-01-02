"""Mechanical collection of native marketplace slice receipts.

The native reducer chooses the first failing JSON chunk and all check headers.
The caller preserves input order and concatenates source-message fragments
using the native-projected separator.
"""

from .category_native import NativeCategoryValidationError, _decode
from .category_page import category_transport

_ROWS = 512
_REDUCE = 256


def _invalid():
    return NativeCategoryValidationError("Invalid native marketplace slice result.")


def _result(project, category, facts, slots):
    rows = project(category, facts, slots)
    if len(rows) != 1 or not isinstance(rows[0], dict):
        raise _invalid()
    return rows[0]


def _reduce(project, section, headers, slots):
    while len(headers) > _REDUCE:
        groups = []
        for start in range(0, len(headers), _REDUCE):
            part = headers[start : start + _REDUCE]
            result = _result(
                project,
                "marketplace-summary",
                {"section": section, "headers": part, "range_start": part[0]["offset"], "range_end": part[-1]["next"]},
                slots,
            ).get("summary")
            if not isinstance(result, dict) or not isinstance(result.get("header"), dict):
                raise _invalid()
            groups.append(result["header"])
        headers = groups
    result = _result(project, "marketplace-summary", {"section": section, "headers": headers}, slots).get("summary")
    if not isinstance(result, dict):
        raise _invalid()
    return result


def project_chunked(facts, slots, contracts):
    project = category_transport()
    result = []
    for index, (section, field) in enumerate((("json", "plugins"), ("policy", "plugins"), ("sources", "issues"))):
        observation = facts[section]
        raw_rows = observation.get(field)
        rows = raw_rows if isinstance(raw_rows, list) else []
        count = len(rows)
        headers, fragments, all_findings, chunks = [], [], [], {}
        for offset in range(0, max(1, count), _ROWS):
            sliced = (
                {**observation, field: rows[offset : offset + _ROWS]} if isinstance(raw_rows, list) else observation
            )
            receipt = _result(
                project,
                "marketplace-chunk",
                {
                    "section": section,
                    "offset": offset,
                    "total": count,
                    "location": facts["locations"][index],
                    "error": facts["error"],
                    "observation": sliced,
                },
                slots,
            )
            meta = receipt.pop("chunk", None)
            findings = receipt.pop("findings", None)
            expected = min(offset + _ROWS, count)
            if (
                not isinstance(meta, dict)
                or meta.keys() != {"section", "offset", "next", "total", "finding_count", "sample", "source_fragment"}
                or meta["section"] != section
                or meta["offset"] != offset
                or meta["next"] != expected
                or meta["total"] != count
                or not isinstance(findings, list)
                or meta["finding_count"] != len(findings)
                or not isinstance(meta["sample"], list)
            ):
                raise _invalid()
            fragment = meta["source_fragment"]
            if fragment is not None:
                if section != "sources" or not isinstance(fragment, str) or not findings:
                    raise _invalid()
                fragments.append(fragment)
                receipt["message"] = ""
            headers.append(
                {
                    "offset": offset,
                    "next": expected,
                    "total": count,
                    "finding_count": len(findings),
                    "sample": meta["sample"],
                    "fields": receipt,
                }
            )
            if section == "json":
                chunks[offset] = findings
            else:
                all_findings.extend(findings)
        summary = _reduce(project, section, headers, slots)
        output = summary.get("fields")
        if not isinstance(output, dict):
            raise _invalid()
        if section == "json":
            chosen = summary.get("chosen")
            if type(chosen) is not int or chosen not in chunks:
                raise _invalid()
            output["findings"] = chunks[chosen]
        else:
            output["findings"] = all_findings
        if section == "sources" and fragments:
            prefix, separator = summary.get("source_prefix"), summary.get("source_separator")
            if not isinstance(prefix, str) or not isinstance(separator, str):
                raise _invalid()
            output["message"] = prefix + separator.join(fragments)
        result.append(_decode(output, "marketplace", slots, contracts[index]))
    return tuple(result)
