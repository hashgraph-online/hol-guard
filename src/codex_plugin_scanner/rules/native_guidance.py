"""Bind the selected native report guidance to the packaged public rule table."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from functools import lru_cache
from typing import NamedTuple

from ..guard.mdm.runtime_request import runtime_answer
from ..guard.native_process_stop_scope import native_process_stop_requested
from .guidance_table import GUIDANCE_SHA256, VerificationRow, guidance_table


class NativeRuleGuidanceError(ValueError):
    """A selected native public report projection was incomplete or unbound."""


class PublicGuidance(NamedTuple):
    safe: str
    dangerous: str
    docs: str
    fixable: bool


@lru_cache(maxsize=1)
def _projection_index() -> dict[str, VerificationRow]:
    table = guidance_table()
    rows = {row["rule_id"]: row for row in table["verification"]}
    if len(rows) != len(table["verification"]) or set(rows) != (
        set(table["package"]) | set(table["analyzer"]) | set(table["specs"])
    ):
        raise NativeRuleGuidanceError("Incomplete packaged scanner guidance verification manifest.")
    return rows


@lru_cache(maxsize=1024)
def _generated_rule(rule: str) -> PublicGuidance:
    """Render a reference to the native-generated row, without resolving precedence."""
    table = guidance_table()
    row = _projection_index()[rule]
    source = row["source"]
    if source == "spec":
        safe, dangerous, _, _ = table["specs"][rule]
    elif source == "package":
        _, safe, dangerous = table["package"][rule]
    elif source == "analyzer":
        _, _, safe, dangerous = table["analyzer"][rule]
    else:
        raise NativeRuleGuidanceError("Invalid packaged scanner guidance source.")
    guide = PublicGuidance(safe, dangerous, table["docs_root"] + "/" + row["docs"], row["fixable"])
    digest = hashlib.sha256(
        json.dumps([rule, *guide], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if digest != row["sha256"]:
        raise NativeRuleGuidanceError("Invalid packaged scanner guidance row.")
    return guide


def _row_digest(row: list[object]) -> str:
    try:
        encoded = json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeError as error:
        raise NativeRuleGuidanceError("Invalid native scanner rule guidance.") from error
    return hashlib.sha256(encoded).hexdigest()


def _check_stop() -> None:
    if native_process_stop_requested():
        raise NativeRuleGuidanceError("Selected native scanner rule guidance unavailable; report stopped.")


def project_guidance(rule_ids: Iterable[str]) -> dict[str, PublicGuidance]:
    """Render native-generated static guidance without launching a process per report."""
    _check_stop()
    requested = sorted(set(rule_ids) & _projection_index().keys())
    result = {rule: _generated_rule(rule) for rule in requested}
    _check_stop()
    return result


def project_native_guidance(rule_ids: Iterable[str]) -> dict[str, PublicGuidance]:
    """Revalidate the finite projection through the selected native diagnostic."""
    _check_stop()
    # Only public, packaged rule identifiers cross the process boundary.
    known = guidance_table()
    public = set(known["package"]) | set(known["analyzer"]) | set(known["specs"])
    requested = sorted(set(rule_ids) & public)
    if not requested:
        return {}
    verification = _projection_index()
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
        return project_guidance(requested)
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
        digest = _row_digest(row)
        if digest != verification[rule]["sha256"]:
            raise NativeRuleGuidanceError("Invalid native scanner rule guidance.")
        result[rule] = guide
    return result
