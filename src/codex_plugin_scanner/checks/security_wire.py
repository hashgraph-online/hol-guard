"""Offline static scanner wire. No source or credential values enter receipts."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import unicodedata
from pathlib import Path
from typing import Literal, TypedDict, cast

from codex_plugin_scanner.checks.workflow_shell import workflow_shell_sources
from codex_plugin_scanner.guard.strict_json_pairs import unique_json_object

from .python_facts import collect, pack_facts, python_symbolic_reference_spans

SCHEMA = "guard.scanner-security-category.v2"
_UNICODE_PROFILES = frozenset({"13.0.0", "14.0.0", "15.0.0", "15.1.0", "16.0.0", "17.0.0"})
MAX_WIRE = 6 * 1024 * 1024
MAX_SINGLE_WIRE = 32 * 1024 * 1024
BATCH_SCHEMA = "guard.scanner-security-batch.v1"
MAX_BATCH_FILES = 64
MAX_BATCH_FINDINGS = 35_000
MAX_SOURCE = 16 * 1024 * 1024
MAX_MATCHES = 10_000
# Leave headroom below serde_json's 128-container recursion budget.
MAX_FACT_DEPTH = 96


class ShellFinding(TypedDict):
    kind: Literal["environment", "gcloud", "gcloud_impersonation"]
    line: int


class SecurityReceipt(TypedDict):
    literal: int | None
    literal_budget: bool
    runtime_budget: bool
    shell_findings: list[ShellFinding]
    python_state: Literal["not_applicable", "size_limit", "parse_or_fact_limit", "parsed"]
    python_lines: list[int]
    python_incomplete: bool
    approval: bool


class SecurityProjectionError(RuntimeError):
    pass


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _scalar(value) -> bool:
    pending = [(value, 0)]
    while pending:
        current, depth = pending.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8")
            except UnicodeEncodeError:
                return False
        elif isinstance(current, dict):
            if depth >= MAX_FACT_DEPTH:
                return False
            pending.extend((item, depth + 1) for pair in current.items() for item in pair)
        elif isinstance(current, (list, tuple)):
            if depth >= MAX_FACT_DEPTH:
                return False
            pending.extend((item, depth + 1) for item in current)
    return True


_NONSCALAR = re.compile(r"[\ud800-\udfff]")
_PRIVATE_OR_NONSCALAR = re.compile(r"[\ud800-\udfff\ue000-\uf8ff\U000f0000-\U000ffffd\U00100000-\U0010fffd]")


def _scalar_observations(facts: dict[str, object], source: str) -> dict[str, object]:
    """Represent unpaired parser/path codepoints as distinct unused private-use scalars.

    The source bytes and offsets remain unchanged. Surrogates and private-use
    scalars are both nonword, nonwhitespace, and caseless. Choosing unused
    scalars keeps literal equality, length and all lexical predicates intact.
    """
    if _scalar(facts):
        return facts
    pending: list[object] = [facts]
    used = {ord(c) for c in _PRIVATE_OR_NONSCALAR.findall(source)}
    escaped: set[int] = set()
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            escaped.update(ord(c) for c in _NONSCALAR.findall(current))
            used.update(ord(c) for c in _PRIVATE_OR_NONSCALAR.findall(current))
        elif isinstance(current, dict):
            pending.extend(item for pair in current.items() for item in pair)
        elif isinstance(current, (tuple, list)):
            pending.extend(current)
    if not escaped:
        raise SecurityProjectionError("Native static observations exceed representation bound")
    free = (
        cp
        for low, high in ((0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD))
        for cp in range(low, high + 1)
        if cp not in used
    )
    try:
        substitutions = {cp: next(free) for cp in sorted(escaped)}
    except StopIteration as error:
        raise SecurityProjectionError("Native static observation encoding exhausted") from error

    def represent(value: object) -> object:
        if isinstance(value, str):
            return value.translate(substitutions)
        if isinstance(value, dict):
            return {
                key.translate(substitutions) if isinstance(key, str) else key: represent(item)
                for key, item in value.items()
            }
        if isinstance(value, (tuple, list)):
            return [represent(item) for item in value]
        return value

    result = cast(dict[str, object], represent(facts))
    if not _scalar(result):
        raise SecurityProjectionError("Native static observation encoding invalid")
    return result


def request_for_file(path: Path, text: str, *, declared: bool, max_matches: int = MAX_MATCHES) -> bytes | None:
    """Create one complete, source-bound native request before dispatch."""
    if type(max_matches) is not int or not 0 <= max_matches <= MAX_MATCHES:
        return None
    if unicodedata.unidata_version not in _UNICODE_PROFILES:
        raise SecurityProjectionError("Native static scanner Unicode profile unavailable")
    try:
        source = text.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if len(source) > MAX_SOURCE:
        # Existing scanner limits original bytes before decoding; text escaping or
        # universal newline translation must never expand the authority.
        raise SecurityProjectionError("Native static source exceeds bound")
    suffix = path.suffix.lower()
    py = (
        collect(text)
        if suffix in {".py", ".pyw"} and ("getenv" in text or "environ" in text)
        else {"state": "not_applicable"}
    )
    if py["state"] == "native_fact_limit":
        raise SecurityProjectionError("Native Python fact collection incomplete")
    if py["state"] == "parsed":
        try:
            py = pack_facts(py)
        except MemoryError as error:
            raise SecurityProjectionError("Native Python observation allocation failed") from error
    python_symbolic = sorted(python_symbolic_reference_spans(path, text))
    workflow = workflow_shell_sources(path, text)
    if len(path.parts) > 256:
        return None
    facts: dict[str, object] = {
        "schema": SCHEMA,
        "unicode_version": unicodedata.unidata_version,
        "source_base64": base64.b64encode(source).decode("ascii"),
        "source_sha256": _digest(source),
        "path_parts": path.parts,
        "suffix": path.suffix,
        "stem": path.stem,
        "declared": declared,
        "max_matches": max_matches,
        "python": py,
        "python_symbolic": python_symbolic,
        "workflow": [
            {
                "text": row.text,
                "script_line_starts": row.script_line_starts,
                "file_line_starts": row.file_line_starts,
            }
            for row in workflow
        ],
    }
    facts = _scalar_observations(facts, text)
    wire = json.dumps(facts, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")
    if len(wire) > MAX_SINGLE_WIRE:
        raise SecurityProjectionError("Native static file exceeds complete request bound")
    return wire


def _bad_number(_):
    raise SecurityProjectionError("Invalid native static receipt")


def file_result(call, wire: bytes, source: str) -> SecurityReceipt:
    """Strict exact request binding and redacted finding shape; never replay."""
    raw = call(wire)
    if not isinstance(raw, bytes) or len(raw) > 2 * 1024 * 1024:
        raise SecurityProjectionError("Native static receipt exceeds bound")
    try:
        reply = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_json_object, parse_constant=_bad_number)
    except (ValueError, RecursionError, UnicodeError, TypeError) as exc:
        raise SecurityProjectionError("Invalid native static receipt") from exc
    if (
        not isinstance(reply, dict)
        or set(reply) != {"schema", "request_sha256", "body"}
        or reply["schema"] != SCHEMA
        or reply["request_sha256"] != _digest(wire)
    ):
        raise SecurityProjectionError("Native static receipt binding mismatch")
    body = reply["body"]
    request = json.loads(wire)
    max_matches = request["max_matches"]
    if type(max_matches) is not int or not 0 <= max_matches <= MAX_MATCHES:
        raise SecurityProjectionError("Invalid native scanner match budget")
    max_line = len(source.splitlines()) + 1
    max_lf_line = source.count("\n") + 1

    def line(value):
        return type(value) is int and 1 <= value <= max_line

    if (
        not isinstance(body, dict)
        or set(body)
        != {
            "literal",
            "literal_budget",
            "runtime_budget",
            "shell_findings",
            "python_state",
            "python_lines",
            "python_incomplete",
            "approval",
        }
        or any(
            type(body[key]) is not bool
            for key in (
                "literal_budget",
                "runtime_budget",
                "python_incomplete",
                "approval",
            )
        )
        or (body["literal"] is not None and not line(body["literal"]))
        or ((body["literal_budget"] or body["runtime_budget"]) and body["literal"] is not None)
        or body["python_state"] not in ("not_applicable", "size_limit", "parse_or_fact_limit", "parsed")
        or not isinstance(body["python_lines"], list)
        or not all(line(n) for n in body["python_lines"])
        or body["python_lines"] != sorted(set(body["python_lines"]))
        or not isinstance(body["shell_findings"], list)
        or (body["runtime_budget"] and (body["literal_budget"] or body["shell_findings"] or body["python_lines"]))
        or (
            not body["runtime_budget"]
            and len(body["shell_findings"]) + len(body["python_lines"]) + int(body["python_incomplete"]) > max_matches
        )
    ):
        raise SecurityProjectionError("Invalid native static disposition")
    for row in body["shell_findings"]:
        if (
            not isinstance(row, dict)
            or set(row) != {"kind", "line"}
            or row["kind"] not in ("environment", "gcloud", "gcloud_impersonation")
            or not line(row["line"])
            or row["line"] > max_lf_line
        ):
            raise SecurityProjectionError("Invalid native credential finding")
    predicted = "parsed" if request["python"]["state"] == "flat_parsed" else request["python"]["state"]
    if body["python_state"] != predicted:
        raise SecurityProjectionError("Native Python coverage state mismatch")
    if body["python_state"] != "parsed" and body["python_lines"]:
        raise SecurityProjectionError("Native Python lines without parsed source")
    if body["python_state"] in ("size_limit", "parse_or_fact_limit") and not body["python_incomplete"]:
        raise SecurityProjectionError("Native Python incomplete coverage concealed")
    if body["python_state"] == "not_applicable" and body["python_incomplete"]:
        raise SecurityProjectionError("Unexpected Python coverage failure")
    return cast(SecurityReceipt, cast(object, body))


_BATCH_START = b'{"schema":"' + BATCH_SCHEMA.encode("ascii") + b'","requests":['
_BATCH_END = b"]}"


def encoded_batch_row(wire: bytes) -> bytes:
    """Encode exactly one ASCII request string for the compact batch wire."""
    return json.dumps(wire.decode("ascii"), ensure_ascii=True, separators=(",", ":")).encode("ascii")


def empty_batch_size() -> int:
    return len(_BATCH_START) + len(_BATCH_END)


def batch_finding_bound(source: str) -> int:
    # Each file has at most 10k credential observations before a closed
    # resource-budget result. A row uses at most 56 encoded bytes here.
    return min(MAX_MATCHES, len(source) + 1)


def batch_fits(count: int, size: int, findings: int) -> bool:
    return 1 <= count <= MAX_BATCH_FILES and size <= MAX_WIRE and findings <= MAX_BATCH_FINDINGS


def make_batch(rows: list[tuple[bytes, str]]) -> bytes | None:
    """Return an exact batch only if its input and worst-case output fit."""
    if not rows or len(rows) > MAX_BATCH_FILES:
        return None
    findings = sum(batch_finding_bound(source) for _, source in rows)
    if findings > MAX_BATCH_FINDINGS:
        return None
    encoded = [encoded_batch_row(wire) for wire, _ in rows]
    size = empty_batch_size() + sum(map(len, encoded)) + len(encoded) - 1
    if not batch_fits(len(rows), size, findings):
        return None
    return _BATCH_START + b",".join(encoded) + _BATCH_END


def batch_results(call, raw: bytes, rows: list[tuple[bytes, str]]) -> list[SecurityReceipt]:
    answer = call(raw)
    if not isinstance(answer, bytes) or len(answer) > 2 * 1024 * 1024:
        raise SecurityProjectionError("Native static batch receipt exceeds bound")
    try:
        reply = json.loads(answer.decode("utf-8"), object_pairs_hook=unique_json_object, parse_constant=_bad_number)
    except (ValueError, RecursionError, UnicodeError, TypeError) as exc:
        raise SecurityProjectionError("Malformed native static batch receipt") from exc
    if (
        not isinstance(reply, dict)
        or set(reply) != {"schema", "request_sha256", "results"}
        or reply["schema"] != BATCH_SCHEMA
        or reply["request_sha256"] != _digest(raw)
        or not isinstance(reply["results"], list)
        or len(reply["results"]) != len(rows)
    ):
        raise SecurityProjectionError("Native static batch receipt binding mismatch")
    results = []
    for (wire, source), result in zip(rows, reply["results"], strict=True):
        receipt = json.dumps(result, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        # Local validation of an already returned receipt, not a second dispatch.
        results.append(file_result(lambda _wire, receipt=receipt: receipt, wire, source))
    return results
