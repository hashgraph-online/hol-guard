"""Route hook rendering to Rust and deliver fixed envelopes during an outage.

Only Rust interprets a verdict or removes approval links. If both native
renderers miss the deadline, the deny contains no verdict-derived text.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from contextlib import suppress
from functools import partial
from pathlib import Path
from typing import Any, Final

from ..native_hook_availability import (
    canonical_harness,
    offline_availability,
    standalone_fail_closed_verdict,
    standalone_queue_failure,
)
from ..native_hook_render import (
    native_render_cli,
    native_render_fail_closed_response,
    native_render_fail_closed_verdict,
)
from ..native_resident_decision import ResidentDecisionError, resident_document

ENVELOPES_CONTRACT_PATH: Final = (
    Path(__file__).resolve().parent.parent / "contracts" / "hook-fail-closed-envelopes.v1.json"
)
_ENVELOPES_SCHEMA: Final = "hol-guard.hook-fail-closed-envelopes.v1"
_ENVELOPE_KINDS: Final = ("pre_tool", "permission", "prompt", "lifecycle", "unmanaged")


def _load_contract() -> dict[str, Any]:
    document = json.loads(ENVELOPES_CONTRACT_PATH.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema") != _ENVELOPES_SCHEMA:
        raise ValueError("hook_fail_closed_envelopes_contract_invalid: schema")
    envelopes = document.get("envelopes")
    if not isinstance(envelopes, dict) or any(
        not isinstance(envelopes.get(kind), dict) or not isinstance(envelopes[kind].get("*"), dict)
        for kind in (*_ENVELOPE_KINDS, "package_block")
    ):
        raise ValueError("hook_fail_closed_envelopes_contract_invalid: envelopes")
    for key in ("defaults", "events", "event_prefixes"):
        if not isinstance(document.get(key), dict):
            raise ValueError(f"hook_fail_closed_envelopes_contract_invalid: {key}")
    for key in ("events", "event_prefixes"):
        if any(kind not in _ENVELOPE_KINDS for kind in document[key].values()):
            raise ValueError(f"hook_fail_closed_envelopes_contract_invalid: {key}")
    return document


_CONTRACT: Final = _load_contract()
LIBRARY_REFUSALS: Final[dict[str, Any]] = _CONTRACT["library_refusals"]
EVIDENCE_DELIVERY: Final[dict[str, Any]] = json.loads(
    ENVELOPES_CONTRACT_PATH.with_name("hook-evidence-delivery.v1.json").read_text(encoding="utf-8")
)
PAUSE_DELIVERY: Final[dict[str, Any]] = _CONTRACT["review_pause_delivery"]
OFFLINE_AVAILABILITY: Final[dict[str, Any]] = offline_availability()
_DECISION = OFFLINE_AVAILABILITY["resident_transport"]["decision"]
_review_document = partial(resident_document, _DECISION)
WORKSPACE_STEPS: Final[dict[str, Any]] = OFFLINE_AVAILABILITY["workspace_steps"]
CURSOR_LAUNCH: Final[dict[str, Any]] = _CONTRACT["cursor_launch"]
CURSOR_REPLIES: Final[dict[str, object]] = _CONTRACT["cursor_replies"]
CURSOR_FROZEN: Final[dict[str, tuple[str, int]]] = {
    name: (output, code) for name, (output, code) in _CONTRACT["cursor_frozen"].items()
}
_DEFAULTS: Final = _CONTRACT["defaults"]
_EVENT_KINDS: Final = _CONTRACT["events"]
_EVENT_PREFIX_KINDS: Final = _CONTRACT["event_prefixes"]
_ENVELOPES: Final = _CONTRACT["envelopes"]
CLI_FAILURE_DELIVERY: Final = _CONTRACT["cli_failure_delivery"]
CLI_BRIDGE_OUTAGE: Final[dict[str, str]] = _CONTRACT["cli_bridge_outage"]

RENDER_UNAVAILABLE_REASON_CODE: Final = str(_DEFAULTS["reason_code"])
RENDER_UNAVAILABLE_REASON: Final = str(_DEFAULTS["reason"])
PROMPT_UNAVAILABLE_REASON: Final = str(_DEFAULTS["prompt_reason"])


def _fill(template: object, values: Mapping[str, str]) -> object:
    """Copy a contract envelope, replacing whole-string placeholders only."""

    if isinstance(template, str):
        return values.get(template, template)
    if isinstance(template, dict):
        return {key: _fill(value, values) for key, value in template.items()}
    if isinstance(template, list):
        return [_fill(item, values) for item in template]
    return template


def _envelope(kind: str, harness: str, **values: str) -> dict[str, object]:
    table = _ENVELOPES[kind]
    template = table.get(canonical_harness(harness), table["*"])
    filled = _fill(template, {f"${name}": value for name, value in values.items()})
    assert isinstance(filled, dict)
    return filled


def kept_for_retry(harness: str, *, guard_home: Path | None = None, deadline: float | None = None) -> dict[str, object]:
    """Render a scalar pending result without repeating the store operation.

    Validation callers omit the home so they never re-enter the resident.
    """
    retry = _CONTRACT["kept_for_retry"]
    expected = _envelope("pre_tool", harness, **retry)
    if guard_home is not None:
        rendered = native_render_fail_closed_response(
            harness, "PreToolUse", **retry, guard_home=guard_home, deadline=deadline
        )
        if rendered is not None and rendered == expected:
            return rendered
    return expected


def fail_closed_pre_tool(
    harness: str,
    *,
    reason: str = RENDER_UNAVAILABLE_REASON,
    reason_code: str = RENDER_UNAVAILABLE_REASON_CODE,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    """A fixed PreToolUse deny with the Rust renderer as the first path."""

    if guard_home is not None:
        rendered = native_render_fail_closed_response(
            harness,
            "PreToolUse",
            reason=reason,
            reason_code=reason_code,
            guard_home=guard_home,
            deadline=deadline,
        )
        if rendered is not None:
            return rendered

    return _envelope("pre_tool", harness, reason=reason, reason_code=reason_code)


def package_block(harness: str, reason: str | None, reason_code: str) -> dict[str, object]:
    """Deliver the fixed package denial without another resident call."""
    message = reason if reason and reason.strip() else _CONTRACT["package_block_reason"]
    return _envelope("package_block", harness, reason=message, reason_code=reason_code)


def render_review_queue_failure(harness: str, *, guard_home: Path, deadline: float | None) -> dict[str, object]:
    """Ask Rust for the queue-write denial, or emit only the fixed outage envelope."""

    for attempt in _DECISION["queue_attempts"]:
        if attempt == "resident":
            rendered = native_render_cli(
                "review_queue_failed", harness, {"verdict": {}}, guard_home=guard_home, deadline=deadline
            )
            if rendered is not None and rendered[0] == "document" and rendered[1] is not None:
                return rendered[1]
        elif attempt == "standalone":
            response = standalone_queue_failure(harness, deadline=deadline)
            if response is not None:
                return response
    return _envelope("pre_tool", harness, **_CONTRACT["review_queue_failed"])


def render_pre_tool_review(
    harness: str,
    verdict: Mapping[str, object],
    *,
    approval: Mapping[str, object] | None,
    guard_home: Path,
    deadline: float | None = None,
) -> dict[str, object]:
    """Resident-rendered paused review with its signed approval link, or a fixed deny.

    The fixed deny carries no link: the review is still queued in the approval inbox.
    """

    inputs = {
        "harness": harness,
        "verdict": dict(verdict),
        # The resident reads only the link and the request id; the stored row can be large.
        "approval": None
        if approval is None
        else {key: value for key in _DECISION["approval"] if isinstance(value := approval.get(key), str)},
        "guard_home": str(guard_home),
    }
    link = inputs["approval"].get("approval_url") if isinstance(inputs["approval"], dict) else None
    approval_url = link if isinstance(link, str) else None
    for attempt in _DECISION["attempts"]:
        if attempt == "review":
            with suppress(ResidentDecisionError):
                response = _review_document(_DECISION["kind"], inputs, guard_home=guard_home, deadline=deadline)
                if response is not None:
                    return response
        elif attempt == "verdict":
            rendered = native_render_fail_closed_verdict(
                harness, verdict, approval_url=approval_url, guard_home=guard_home, deadline=deadline
            )
            if rendered is not None:
                return rendered
        elif attempt == "standalone":
            standalone = standalone_fail_closed_verdict(harness, verdict, approval_url=approval_url, deadline=deadline)
            if standalone is not None:
                return standalone
    return fail_closed_pre_tool(harness)


def _event_row(event_name: str, events: Mapping[str, Any], prefixes: Mapping[str, Any], default: object) -> Any:
    compact = event_name.strip().lower().replace("_", "").replace("-", "")
    if compact in events:
        return events[compact]
    return next((row for prefix, row in prefixes.items() if compact.startswith(prefix)), default)


def fail_closed_event_kind(event_name: str) -> str:
    return str(_event_row(event_name, _EVENT_KINDS, _EVENT_PREFIX_KINDS, "lifecycle"))


def offline_worker_delivery(harness: str, event: str, *, expired: bool) -> tuple[dict[str, object], bool]:
    """Copy a packaged worker document, substituting only its wire event label."""
    plan = OFFLINE_AVAILABILITY["worker_fallback"]
    host = canonical_harness(harness)
    family = plan["families"][fail_closed_event_kind(event)]
    exact = plan["events"].get(event, {})
    row = exact.get(host, exact.get("*", family.get(host, family["*"])))
    document = _fill(row.get("expired", row["document"]) if expired else row["document"], {"$event_name": event})
    assert isinstance(document, dict)
    return document, "expired" in row and not expired


def offline_document_delivery(harness: str, event_name: str, response: Mapping[str, object]) -> int | None:
    """Read the bundled exit status, with null denoting no output."""
    plan = CLI_FAILURE_DELIVERY["documents"]
    row = _event_row(event_name, plan["events"], plan["prefixes"], plan["default"])
    statuses = plan["statuses"][row[int(bool(response))]]
    events = statuses.get(harness, statuses["*"])
    return events.get(event_name, events["*"])


def failure_reason(kind: str, reason: str, prompt_reason: str) -> str:
    fields = {"reason": reason, "prompt_reason": prompt_reason}
    return fields[CLI_FAILURE_DELIVERY["reason_fields"][kind]]


def fail_closed_response(
    harness: str,
    event_name: str,
    *,
    reason: str = RENDER_UNAVAILABLE_REASON,
    reason_code: str = RENDER_UNAVAILABLE_REASON_CODE,
    prompt_reason: str | None = None,
    missing_worker: bool = False,
    guard_home: Path | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    """Fixed response when the resident cannot answer a hook.

    Prompt, permission and tool events get a constant deny in the harness
    envelope. Other events observe activity that already happened, so they get
    a constant payload that carries no verdict. Nothing here reads the payload
    or the posture, and nothing here ever authorizes an action.
    """

    if missing_worker:
        template = OFFLINE_AVAILABILITY["structured"].get(event_name, {}).get(canonical_harness(harness))
        if isinstance(template, dict):
            document = _fill(template, {"$reason": reason, "$reason_code": reason_code})
            assert isinstance(document, dict)
            return document
    if guard_home is not None:
        with suppress(OSError, RuntimeError, TypeError, ValueError):
            rendered = native_render_fail_closed_response(
                canonical_harness(harness),
                event_name,
                reason=reason,
                reason_code=reason_code,
                prompt_reason=prompt_reason,
                guard_home=guard_home,
                deadline=deadline,
            )
            if rendered is not None:
                return rendered
    kind = fail_closed_event_kind(event_name)
    reason = failure_reason(kind, reason, prompt_reason or PROMPT_UNAVAILABLE_REASON)
    return _envelope(kind, harness, reason=reason, reason_code=reason_code, event_name=event_name)
