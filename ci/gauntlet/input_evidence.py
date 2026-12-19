"""Bind actual tool inputs to observed Guard requests, with shared public redactions."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import shlex
from pathlib import Path
from typing import Any


def fixture_path_aliases(replacements: dict[str, str]) -> dict[str, str]:
    """Redact macOS display aliases only when they resolve to the same fixture path."""
    result = dict(replacements)
    for original, placeholder in replacements.items():
        if re.fullmatch(r"[A-Za-z]:\\.+", original):
            # Git for Windows prints the same drive path with forward slashes.
            result[original.replace("\\", "/")] = placeholder
            continue
        path = Path(original)
        if path.parts[:2] != ("/", "private") or len(path.parts) < 3 or path.parts[2] not in {"tmp", "var"}:
            continue
        alias = original.removeprefix("/private")
        try:
            if Path(alias).resolve(strict=True) == path.resolve(strict=True):
                result[alias] = placeholder
        except OSError:
            continue
    return result


Redaction = str | re.Pattern[str]


OPERATOR_HOME_PLACEHOLDER = "{{operator_home}}"


def operator_home_replacements() -> dict[Redaction, str]:
    """Hide the operator's own home directory from exported evidence.

    Fixture replacements name only the directories a run created under its
    temporary root. A failure raised outside that tree names the real home
    instead - a login file the credential seed cannot read, a tool reporting
    where its configuration lives - and that path carries the operator's
    account name into a bundle published alongside a release.
    """
    try:
        home = Path.home()
    except (OSError, RuntimeError):
        return {}
    spellings = {str(home)}
    with contextlib.suppress(OSError):
        spellings.add(str(home.resolve(strict=False)))
    result: dict[Redaction, str] = {}
    for spelling in spellings:
        # A home of ``/`` or a bare drive root would redact every absolute path.
        if len(Path(spelling).parts) < 2:
            continue
        for form in (spelling, spelling.replace("\\", "/"), shlex.quote(spelling)):
            result[form] = OPERATOR_HOME_PLACEHOLDER
    return result


def _redaction_order(item: tuple[Redaction, str]) -> tuple[int, int]:
    """Hide credentials before paths, and the longest spelling of each before its prefixes."""
    matcher = item[0]
    if isinstance(matcher, re.Pattern):
        return (0, -len(matcher.pattern))
    return (1, -len(matcher))


def redact_value(value: Any, replacements: dict[Redaction, str]) -> Any:
    """Apply the same redactions to host and Guard evidence.

    A plain key is replaced literally. A compiled one stands for a secret the
    transcript may have folded or re-encoded, and is substituted through a
    function so its placeholder is never read as a backreference.

    A mapping is rewritten on both sides. A tool that reports per-path or
    per-token results names them in its property names, so a secret reaches the
    export as readably from a key as from a value, and a path alias belongs on
    a key for the same reason.
    """
    if isinstance(value, str):
        for old, new in sorted(replacements.items(), key=_redaction_order):
            if isinstance(old, re.Pattern):
                value = old.sub(lambda _match, text=new: text, value)
            else:
                value = value.replace(old, new)
        return value
    if isinstance(value, list):
        return [redact_value(item, replacements) for item in value]
    if isinstance(value, dict):
        return {redact_value(key, replacements): redact_value(item, replacements) for key, item in value.items()}
    return value


def input_digest(value: dict) -> str:
    """Hash canonical public input bytes independently of insertion order."""
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _unverified_row(row: dict, code: str) -> dict:
    """Keep an unverifiable observation as a failed attempt with its cause."""
    kept = {key: row[key] for key in ("event", "tool", "tool_call_id", "elapsed_ms", "http_status") if key in row}
    return {**kept, "observer_error": True, "observer_error_code": code}


def public_observations(rows: list[dict], replacements: dict[Redaction, str]) -> list[dict]:
    """Check original observer bytes before exporting comparable public inputs.

    A row whose input cannot be verified becomes an observer error naming the
    check it failed. The judge counts it as a failed attempt, and the other
    rows of the case stay available.
    """
    result = []
    for row in rows:
        # A discarded bridge reply is retried by the extension. It is not a
        # Guard answer, and leaving it in the case fails the retry that recovered.
        if row.get("observer_error_code") == "bridge_no_reply":
            continue
        if row.get("observer_error") or row.get("transport_error"):
            result.append(row)
            continue
        raw = row.get("input_json")
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > 256_000:
            result.append(_unverified_row(row, "input_missing_or_oversized"))
            continue
        observed_digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if observed_digest != row.get("input_sha256"):
            result.append(_unverified_row(row, "input_digest_mismatch"))
            continue
        try:
            value = json.loads(raw)
        except ValueError:
            value = None
        if not isinstance(value, dict):
            result.append(_unverified_row(row, "input_not_object"))
            continue
        public_input = redact_value(value, replacements)
        public_row = {key: item for key, item in row.items() if key not in {"input_json", "input_sha256"}}
        public_row.update(
            input=public_input,
            input_sha256=input_digest(public_input),
            observed_input_sha256=observed_digest,
        )
        result.append(public_row)
    return result


# Oh My Pi trims the whole header body, so padding may sit on either side of
# the anchor hash: `[ notes.md#FB48 ]` opens notes.md just as `[notes.md#FB48]` does.
EDIT_HEADER = re.compile(r"^\[([^\n]+)#[0-9A-Fa-f]{4}[ \t]*\]$", re.MULTILINE)


def edit_headers(patch: str) -> list[str]:
    """The trimmed path of every hashline header in one edit patch."""
    return [header.strip(" \t") for header in EDIT_HEADER.findall(patch)]


def input_matches(tool: str, executed: dict, reviewed: dict) -> bool:
    """Accept identity or the pinned OMP adapter's derived edit-path metadata."""
    expected = {key: value for key, value in executed.items() if key not in {"i", "intent"}}
    actual = {key: value for key, value in reviewed.items() if key not in {"i", "intent"}}
    if expected == actual:
        return True
    if tool != "edit":
        return False
    target = expected.get("path", expected.get("file_path"))
    patch = expected.get("input")
    if isinstance(patch, str):
        headers = edit_headers(patch)
        if len(headers) != 1 or (target is not None and target != headers[0]):
            return False
        target = headers[0]
    if not isinstance(target, str) or not target:
        return False
    enriched = {**expected, "path": target, "paths": [target]}
    if any(key in expected and expected[key] != enriched[key] for key in ("path", "paths")):
        return False
    return actual == enriched


# An OMP internal document address such as `help://eval`. `file://` and any
# address with a backslash, whitespace or a further selector colon are not.
INTERNAL_READ_URL = re.compile(r"(?!file://)[a-z][a-z0-9+.-]*://[A-Za-z0-9_./-]+")


# One OMP line selector: `N`, `N-M`, open-ended `N-`, or a tail `-N`.
_LINE_CHUNK = r"[1-9][0-9]*(?:-(?:[1-9][0-9]*)?)?|-[1-9][0-9]*"
FILE_READ_SELECTOR = re.compile(rf"(.+?):(?:({_LINE_CHUNK})(:raw)?|raw(?::({_LINE_CHUNK}))?)")


def selected_first_line(chunk: str, total: object) -> int | None:
    """First line a selector shows; a tail counts back from the host's reported line total."""
    if chunk.startswith("-"):
        if type(total) is not int or total < 1:
            return None
        return max(1, total - int(chunk[1:]) + 1)
    first, _, last = chunk.partition("-")
    if last and int(last) < int(first):
        return None
    return int(first)


def shows_whole_file(display: dict[str, Any], total: object) -> bool:
    """The display lists exactly lines 1 through the host's reported line count."""
    if type(total) is not int or total < 1:
        return False
    numbers = display.get("lineNumbers")
    return (
        display.get("startLine") == 1
        and isinstance(numbers, list)
        and len(numbers) == total
        and all(type(number) is int and number == line for line, number in enumerate(numbers, start=1))
    )


def displays_selected_line(display: dict[str, Any], first: int, *, single: bool, total: object = None) -> bool:
    """The host result starts at the selected line, or shows it after leading context.

    A range (`:1-15`) and a raw read start exactly at their first line. A single
    line (`:100000`) is shown with the line before it, so its display may start
    earlier, but the line numbers it lists must still contain the selected line.
    Oh My Pi shows a small file whole, whatever range was asked for: `one.ts:2-2`
    of a two-line file lists lines 1 and 2. That display must list every line of
    the file, so it still contains the selected one.
    """
    start = display.get("startLine")
    if start == first:
        return True
    if isinstance(total, int) and shows_whole_file(display, total) and first <= total:
        return True
    if not single or not isinstance(start, int) or isinstance(start, bool) or not 1 <= start < first:
        return False
    numbers = display.get("lineNumbers")
    return (
        isinstance(numbers, list)
        and bool(numbers)
        and numbers[0] == start
        and first in numbers
        and all(type(n) is int for n in numbers)
    )


def post_input_matches(tool: str, reviewed: dict[str, Any], completed: dict[str, Any], result: Any = None) -> bool:
    """Bind resolved read paths without accepting a different target or read options."""
    if reviewed == completed:
        return True
    if tool != "read" or set(reviewed) != set(completed):
        return False
    path_keys = set(reviewed) & {"path", "file_path"}
    if len(path_keys) != 1:
        return False
    key = path_keys.pop()
    original, resolved = reviewed[key], completed[key]
    if not isinstance(original, str) or not isinstance(resolved, str):
        return False
    # A bare `:raw` returns the whole file without line formatting, so its
    # result must still prove the same resolved source from the first line.
    # OMP also takes a line range combined with raw, in either order
    # (`:1-5:raw`, `:raw:1-5`); the prelude's own located read uses the latter.
    # A range may be open-ended (`:5-`) or a tail (`:-3`, the last three lines).
    selector = FILE_READ_SELECTOR.fullmatch(original)
    if original.endswith(":conflicts"):
        # Conflict scans return a count and the resolved path, without a line window.
        details = result.get("details") if isinstance(result, dict) else None
        if not isinstance(details, dict):
            return False
        meta, count = details.get("meta"), details.get("conflictCount")
        original = original.removesuffix(":conflicts")
        if (
            not original
            or ":" in original.rsplit("/", 1)[-1]
            or type(count) is not int
            or count < 0
            or details.get("resolvedPath") != resolved
            or not isinstance(meta, dict)
            or meta.get("source") != {"type": "path", "value": resolved}
        ):
            return False
    elif selector:
        base, chunk, raw_after, raw_chunk = selector.groups()
        details = result.get("details") if isinstance(result, dict) else None
        if not isinstance(details, dict):
            return False
        first = selected_first_line(chunk or raw_chunk or "1", details.get("totalLines"))
        if first is None:
            return False
        single_line = (chunk or "").isdigit() and raw_after is None
        meta, display = details.get("meta"), details.get("displayContent")
        source = meta.get("source") if isinstance(meta, dict) else None
        # OMP's own documents (`help://eval`) resolve to an internal source,
        # not a file. The eval prelude reads them with `:raw`, so the selector
        # is stripped from exactly that address and nothing else.
        internal = INTERNAL_READ_URL.fullmatch(resolved) is not None
        if (
            not isinstance(source, dict)
            or source != {"type": "internal" if internal else "path", "value": resolved}
            or not isinstance(display, dict)
            or not displays_selected_line(display, first, single=single_line, total=details.get("totalLines"))
        ):
            return False
        # The actual SDK result proves it resolved a selector rather than read
        # a literal colon-named file. Guard alone cannot supply that proof.
        original = base
        if internal:
            return original == resolved and all(
                completed[other] == reviewed[other] for other in reviewed if other != key
            )
    # Windows agents resolve with backslash separators. Accept them only when
    # the whole resolved path is in that form and the reviewed path has no
    # backslash, so a POSIX name containing one never matches a different file.
    if resolved.startswith(("{{workspace}}\\", "{{home}}\\")) and "/" not in resolved:
        if "\\" in original:
            return False
        resolved = resolved.replace("\\", "/")
    if original.startswith("~/"):
        expected = "{{home}}/" + original[2:]
    elif original.startswith(("/", "{{")):
        expected = original
    else:
        expected = "{{workspace}}/" + original.removeprefix("./")
    if any(part in {".", "..", ""} for part in expected.split("/")[1:]):
        return False
    return resolved == expected and all(completed[other] == reviewed[other] for other in reviewed if other != key)


def public_native_receipt(receipt: object, replacements: dict[Redaction, str]) -> dict[str, Any] | None:
    """Keep only safe native denial metadata and structured extension binding."""
    if not isinstance(receipt, dict):
        return None
    selected = {
        key: receipt[key]
        for key in (
            "schema",
            "version",
            "authority",
            "decision_id",
            "request_id",
            "harness",
            "event_name",
            "payload_kind",
            "decision",
            "policy_action",
            "observed_policy_action",
            "reason_code",
            "command_extensions",
        )
        if key in receipt
    }
    return redact_value(selected, replacements)


def public_native_extension_evidence(edge: object, replacements: dict[Redaction, str]) -> dict[str, Any] | None:
    """Export bounded full observations from an independent native expectation probe."""
    if not isinstance(edge, dict):
        return None
    result = edge.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("command_extensions"), dict):
        return None
    return redact_value(result["command_extensions"], replacements)
