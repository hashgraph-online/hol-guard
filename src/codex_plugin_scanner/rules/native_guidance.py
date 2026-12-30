"""Bind the selected native report guidance to the packaged public rule table."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import NamedTuple

from ..guard.mdm.runtime_request import runtime_answer
from ..guard.native_process_stop_scope import native_process_stop_requested
from .analyzer_guidance import ANALYZER_GUIDANCE
from .guidance_table import GUIDANCE_SHA256, guidance_table
from .package_guidance import PACKAGE_GUIDANCE
from .registry import get_rule_docs_url, get_rule_spec


class NativeRuleGuidanceError(ValueError):
    """A selected native public report projection was incomplete or unbound."""


class PublicGuidance(NamedTuple):
    safe: str
    dangerous: str
    docs: str
    fixable: bool


def _known(rule: str) -> PublicGuidance | None:
    spec = get_rule_spec(rule)
    guide = spec or PACKAGE_GUIDANCE.get(rule) or ANALYZER_GUIDANCE.get(rule)
    return (
        None
        if guide is None
        else PublicGuidance(
            guide.safe_example, guide.dangerous_example, get_rule_docs_url(rule), bool(spec and spec.fixable)
        )
    )


def project_guidance(rule_ids: Iterable[str]) -> dict[str, PublicGuidance]:
    if native_process_stop_requested():
        raise NativeRuleGuidanceError("Selected native scanner rule guidance unavailable; report stopped.")
    # Only public, packaged rule identifiers cross the process boundary.
    known = guidance_table()
    public = set(known["package"]) | set(known["analyzer"]) | set(known["specs"])
    requested = sorted(set(rule_ids) & public)
    if not requested:
        return {}
    verification = {row["rule_id"]: row["sha256"] for row in known["verification"]}
    if len(verification) != len(known["verification"]) or set(verification) != public:
        raise NativeRuleGuidanceError("Incomplete packaged scanner guidance verification manifest.")
    request = json.dumps(
        {"schema": "guard.scanner-guidance-request.v1", "rubric_sha256": GUIDANCE_SHA256, "rules": requested},
        ensure_ascii=True,
        separators=(",", ":"),
    )
    dispatched = False
    prepared = False

    def prepare() -> str:
        nonlocal prepared
        prepared = True
        return request

    def mark() -> None:
        nonlocal dispatched
        dispatched = True

    reply = runtime_answer(
        "native-scanner-rule-guidance-v1",
        "scanner-rule-guidance",
        prepare,
        output_limit=512 * 1024,
        timeout_seconds=5.0,
        status_timeout_seconds=5.0,
        bounded_input=True,
        on_dispatch=mark,
        reject_duplicate_reply_keys=True,
    )
    if native_process_stop_requested():
        raise NativeRuleGuidanceError("Selected native scanner rule guidance unavailable; report stopped.")
    if reply is None and not dispatched and not prepared:
        return {rule: row for rule in requested if (row := _known(rule)) is not None}
    header = {
        "schema": "guard.scanner-guidance-result.v1",
        "request_sha256": hashlib.sha256(request.encode("ascii")).hexdigest(),
    }
    # Exact identity, type, and ordered public strings. Never trust arbitrary native prose.
    rows = reply.get("rows") if reply is not None else None
    if (
        not dispatched
        or reply is None
        or set(reply) != {*header, "rows"}
        or any(reply.get(key) != value for key, value in header.items())
        or not isinstance(rows, list)
        or len(rows) != len(requested)
    ):
        raise NativeRuleGuidanceError("Selected native scanner rule guidance unavailable.")
    result = {}
    for rule, row in zip(requested, rows, strict=True):
        if not isinstance(row, list) or len(row) != 5 or row[0] != rule or type(row[4]) is not bool:
            raise NativeRuleGuidanceError("Invalid native scanner rule guidance.")
        if not all(isinstance(value, str) for value in row[1:4]):
            raise NativeRuleGuidanceError("Invalid native scanner rule guidance.")
        guide = PublicGuidance(*row[1:])
        digest = hashlib.sha256(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
        if digest != verification[rule]:
            raise NativeRuleGuidanceError("Invalid native scanner rule guidance.")
        result[rule] = guide
    return result
