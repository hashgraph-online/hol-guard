"""Publish the local ABOM only after the complete native projection validates."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator, Mapping
from typing import TYPE_CHECKING, cast

from ..native_runtime import _run_native_process, native_runtime_status

if TYPE_CHECKING:
    from ..store import GuardStore

_FEATURE = "abom-export-fragment-v1"
_OPERATION = "abom-export-fragment"
_INVALID = "native_abom_export_unavailable"
_FRAME_BYTES = 2 * 1024 * 1024
_BATCH_BYTES = 1024 * 1024
_MAX_ROWS = 4096
_FIELDS = (
    "artifact_name",
    "harness",
    "artifact_type",
    "source_scope",
    "last_policy_action",
    "present",
    "last_changed_at",
)


def _wire(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _batches(inventory: list[dict[str, object]]) -> Iterator[list[list[object]]]:
    page: list[list[object]] = []
    size = 0
    for item in inventory:
        row = [item.get(field) for field in _FIELDS]
        # Only the seven literal display cells cross twice. The complete raw
        # record (including private fields) never enters this helper.
        contribution = len(_wire(row)) + 96
        if page and (size + contribution > _BATCH_BYTES or len(page) >= _MAX_ROWS):
            yield page
            page, size = [], 0
        page.append(row)
        size += contribution
    if page or not inventory:
        yield page


def build_abom_payload(store: GuardStore, *, now: Callable[[], str]) -> dict[str, object]:
    inventory = store.list_inventory()
    runtime = native_runtime_status()
    identity, capabilities = runtime.identity, runtime.capabilities
    if not runtime.available or not runtime.compatible or identity is None or capabilities is None:
        raise ValueError(_INVALID)
    if _FEATURE not in capabilities.features:
        return _legacy_payload(inventory, now=now)

    verdicts: list[str] = []
    fragments: list[str] = []
    for batch in _batches(inventory):
        header = not fragments
        request = _wire({"schema": _FEATURE, "header": header, "rows": batch})
        if len(request) >= _FRAME_BYTES:
            raise ValueError(_INVALID)
        output = _run_native_process(
            identity.path,
            (_OPERATION, "--stdin"),
            input_text=request.decode("utf-8"),
            timeout_seconds=10.0,
            output_limit=_FRAME_BYTES,
        )
        rendered, batch_verdicts = _bound_reply(output, request, len(batch), header=header)
        fragments.append(rendered)
        verdicts.extend(batch_verdicts)

    if len(verdicts) != len(inventory):
        raise ValueError(_INVALID)
    return {
        "generated_at": now(),
        "artifact_count": len(verdicts),
        "artifacts": [{**item, "trust_verdict": verdict} for item, verdict in zip(inventory, verdicts, strict=True)],
        "markdown": "".join(fragments),
    }


def _bound_reply(output: str | None, request: bytes, expected_count: int, *, header: bool) -> tuple[str, list[str]]:
    try:
        payload: object = json.loads(output or "")
    except (ValueError, RecursionError):
        raise ValueError(_INVALID) from None
    if not isinstance(payload, Mapping):
        raise ValueError(_INVALID)
    reply = cast(Mapping[str, object], payload)
    count, verdicts, markdown = reply.get("row_count"), reply.get("verdicts"), reply.get("markdown")
    if (
        reply.keys() != {"schema", "request_sha256", "row_count", "verdicts", "markdown"}
        or reply["schema"] != _FEATURE
        or reply["request_sha256"] != hashlib.sha256(request).hexdigest()
        or type(count) is not int
        or count != expected_count
        or not isinstance(verdicts, list)
        or len(verdicts) != expected_count
        or not all(isinstance(verdict, str) and verdict for verdict in verdicts)
        or not isinstance(markdown, str)
        or not markdown.startswith("# HOL Guard ABOM\n\n" if header else "| ")
        or not markdown.endswith("\n")
    ):
        raise ValueError(_INVALID)
    return markdown, cast(list[str], verdicts)


def _legacy_payload(inventory: list[dict[str, object]], *, now: Callable[[], str]) -> dict[str, object]:
    artifacts = []
    markdown_lines = [
        "# HOL Guard ABOM",
        "",
        "| Artifact | Harness | Type | Scope | Verdict | Present | Last changed |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in inventory:
        trust_verdict = str(item.get("last_policy_action") or "unknown")
        artifacts.append({**item, "trust_verdict": trust_verdict})
        markdown_lines.append(
            "| "
            f"{item['artifact_name']} | {item['harness']} | {item['artifact_type']} | {item['source_scope']} | "
            f"{trust_verdict} | {'yes' if item['present'] else 'no'} | {item.get('last_changed_at') or 'never'} |"
        )
    return {
        "generated_at": now(),
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
        "markdown": "\n".join(markdown_lines) + "\n",
    }
