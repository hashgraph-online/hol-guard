"""Reassemble verified native category result pages, not check decisions."""

import base64
import hashlib
import json
import time
from collections.abc import Callable, Sequence
from typing import Any

from ..guard import native_runtime
from ..guard.strict_json_pairs import unique_json_object
from .category_native import CheckContract, NativeCategoryValidationError, _decode


class PageError(ValueError):
    pass


def _collect_byte_pages(page, digest, request, category):
    output = bytearray()
    total = page.get("total")
    result_digest = page.get("result_sha256")
    keys = {"schema", "category", "request_sha256", "start", "next", "total", "result_sha256", "data"}
    if type(total) is not int or not 0 < total <= 512 * 1024 * 1024:
        raise PageError("Invalid native category byte length.")
    if not isinstance(result_digest, str) or len(result_digest) != 64:
        raise PageError("Invalid native category result digest.")
    while True:
        if (
            not isinstance(page, dict)
            or page.keys() != keys
            or page["schema"] != "guard-scanner-category-byte-page.v1"
            or page["category"] != category
            or page["request_sha256"] != digest
            or type(page["start"]) is not int
            or page["start"] != len(output)
            or type(page["next"]) is not int
            or not len(output) < page["next"] <= total
            or page["total"] != total
            or page["result_sha256"] != result_digest
            or not isinstance(page["data"], str)
        ):
            raise PageError("Invalid native category byte page.")
        raw = base64.b64decode(page["data"], validate=True)
        if len(raw) != page["next"] - len(output):
            raise PageError("Native category byte page is incomplete.")
        output.extend(raw)
        if len(output) == total:
            if hashlib.sha256(output).hexdigest() != result_digest:
                raise PageError("Native category result digest mismatch.")
            rows = json.loads(output, object_pairs_hook=unique_json_object)
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise PageError("Invalid native category result.")
            return rows
        page, digest = request(len(output))


def collect_pages(request: Callable[[int], tuple[dict[str, Any], str]], category: str) -> list[dict[str, Any]]:
    start = 0
    headers: list[dict[str, Any]] | None = None
    result: list[dict[str, Any]] = []
    total = 0
    offsets: list[int] = []
    while True:
        page, digest = request(start)
        if start == 0 and isinstance(page, dict) and page.get("schema") == "guard-scanner-category-byte-page.v1":
            return _collect_byte_pages(page, digest, request, category)
        keys = {"schema", "category", "request_sha256", "start", "next", "total", "headers", "groups"}
        if (
            not isinstance(page, dict)
            or page.keys() != keys
            or page["schema"] != "guard-scanner-category-page.v1"
            or page["category"] != category
            or page["request_sha256"] != digest
            or type(page["start"]) is not int
            or page["start"] != start
            or type(page["next"]) is not int
            or type(page["total"]) is not int
            or not 0 <= start <= page["next"] <= page["total"]
            or (start != page["total"] and page["next"] == start)
            or not isinstance(page["headers"], list)
            or not isinstance(page["groups"], list)
        ):
            raise PageError("Invalid native category page.")
        if headers is None:
            headers = page["headers"]
            total = page["total"]
            offset = 0
            for header in headers:
                if (
                    not isinstance(header, dict)
                    or header.keys() != {"fields", "finding_count"}
                    or not isinstance(header["fields"], dict)
                    or "findings" in header["fields"]
                    or type(header["finding_count"]) is not int
                    or header["finding_count"] < 0
                ):
                    raise PageError("Invalid native category check header.")
                offsets.append(offset)
                offset += header["finding_count"]
                result.append({**header["fields"], "findings": []})
            if sum(row["finding_count"] for row in headers) != total:
                raise PageError("Category finding count mismatch.")
        elif page["headers"] != headers or page["total"] != total:
            raise PageError("Category check headers changed.")
        cursor = start
        for group in page["groups"]:
            if (
                not isinstance(group, dict)
                or group.keys() != {"check", "start", "findings"}
                or type(group["check"]) is not int
                or not 0 <= group["check"] < len(result)
                or type(group["start"]) is not int
                or not isinstance(group["findings"], list)
                or not group["findings"]
                or any(not isinstance(f, dict) for f in group["findings"])
            ):
                raise PageError("Invalid category finding group.")
            check = group["check"]
            row = result[check]["findings"]
            if (
                group["start"] != len(row)
                or offsets[check] + group["start"] != cursor
                or len(row) + len(group["findings"]) > headers[check]["finding_count"]
            ):
                raise PageError("Category finding group not contiguous.")
            row.extend(group["findings"])
            cursor += len(group["findings"])
        if cursor != page["next"]:
            raise PageError("Incomplete category page.")
        start = cursor
        if start == total:
            if any(
                len(check["findings"]) != header["finding_count"] for check, header in zip(result, headers, strict=True)
            ):
                raise PageError("Incomplete category findings.")
            return result


# Candidate native-only category transport. Raw repository labels stay local;
# the compact request only carries structural facts and opaque slot positions.
_FEATURE = "native-scanner-category-page-v2"
_COMMAND = "scanner-category-validation-page"
_LIMIT = 4 * 1024 * 1024
_REPLY = 2 * 1024 * 1024


def _pack(values) -> str:
    return base64.b64encode(bytes(values)).decode("ascii")


def compact_facts(category: str, facts: dict[str, Any]) -> dict[str, Any]:
    if category == "claude":
        packages = []
        for pkg in facts["packages"]:
            updated = {
                **pkg,
                "paths": _pack(
                    3 * ("path", "pluginPath", "directory").index(row["field"])
                    + ("empty", "relative", "other").index(row["shape"])
                    for row in pkg["paths"]
                ),
            }
            if pkg["plugins_strict"] is not None:
                updated["plugins_strict"] = _pack(
                    ("absent", "bool", "other").index(item) for item in pkg["plugins_strict"]
                )
            packages.append(updated)
        return {**facts, "packages": packages}
    if category == "gemini":
        return {**facts, **{key: _pack(int(v) for v in facts[key]) for key in ("command_valid", "transport_hardened")}}
    if category == "marketplace":
        updated = {**facts}
        for section, field in (("json", "plugins"), ("policy", "plugins"), ("sources", "issues")):
            original = facts[section]
            rows = original.get(field)
            if original["status"] != "present" or rows is None:
                continue
            if section == "json":
                packed = _pack(
                    0
                    if row["kind"] == "not_object"
                    else 1 + 2 * ("not_object", "invalid", "valid").index(row["source"]) + int(row["policy_present"])
                    for row in rows
                )
            elif section == "policy":
                packed = _pack(
                    0
                    if row["kind"] == "not_object"
                    else 1 + int(row["installation"]) + 2 * int(row["authentication"]) + 4 * int(row["category"])
                    for row in rows
                )
            else:
                packed = _pack(
                    0
                    if row is None
                    else 1
                    + (
                        "invalid_entry",
                        "missing_source",
                        "unsafe_source",
                        "missing_path",
                        "not_dot_relative",
                        "escapes_root",
                    ).index(row)
                    for row in rows
                )
            updated[section] = {**original, field: packed}
        return updated
    raise NativeCategoryValidationError("Unknown native page category.")


def category_transport():

    def offered(status):
        return (
            status.available
            and status.compatible
            and status.identity is not None
            and status.capabilities is not None
            and _FEATURE in status.capabilities.features
        )

    deadline = time.monotonic() + 10
    provider = native_runtime.native_runtime_status
    status = provider(deadline_monotonic=deadline)
    if not offered(status):
        provider = native_runtime.native_bundled_helper_status
        status = provider(deadline_monotonic=deadline)
        if status.manifest is None:
            raise NativeCategoryValidationError("Native category helper is unavailable.")
    if not offered(status) or status.identity is None:
        raise NativeCategoryValidationError("Native category helper is unavailable.")
    identity = status.identity

    def project(category, payload, slots):
        if len(slots) > 200004 or any(not isinstance(slot, str) for slot in slots):
            raise NativeCategoryValidationError("Invalid native category slot table.")

        def request(start):
            wire = json.dumps(
                {
                    "schema": "guard-scanner-category-page-request.v2",
                    "category": category,
                    "slot_count": len(slots),
                    "facts": payload,
                    "start": start,
                },
                ensure_ascii=True,
                allow_nan=False,
                separators=(",", ":"),
            )
            if len(wire) > _LIMIT:
                raise NativeCategoryValidationError("Native category request exceeds bounded transport.")
            digest = hashlib.sha256(wire.encode("ascii")).hexdigest()
            deadline = time.monotonic() + 25
            before = provider(deadline_monotonic=deadline)
            if not offered(before) or before.identity != identity:
                raise NativeCategoryValidationError("Native category identity changed.")
            response = native_runtime._run_native_process(
                identity.path,
                (_COMMAND, "--stdin"),
                input_text=wire,
                timeout_seconds=max(0, deadline - time.monotonic()),
                output_limit=_REPLY,
                bounded_input_deadline=deadline,
            )
            after = provider(deadline_monotonic=deadline)
            if response is None or not offered(after) or after.identity != identity:
                raise NativeCategoryValidationError("Native category page unavailable.")
            decoded = json.loads(response, object_pairs_hook=unique_json_object)
            return decoded, digest

        try:
            rows = collect_pages(request, category)
        except (PageError, OSError, ValueError, TypeError) as error:
            raise NativeCategoryValidationError("Native category page was invalid.") from error
        return rows

    return project


def run_paged_category(
    category: str, facts: dict[str, Any], slots: Sequence[str], contracts: tuple[CheckContract, ...]
):
    rows = category_transport()(category, compact_facts(category, facts), slots)
    if len(rows) != len(contracts):
        raise NativeCategoryValidationError("Native category check count mismatch.")
    return tuple(_decode(row, category, slots, contract) for row, contract in zip(rows, contracts, strict=True))
