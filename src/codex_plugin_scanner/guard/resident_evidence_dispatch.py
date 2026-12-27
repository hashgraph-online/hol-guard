"""Frame settled hook evidence for the native daemon and relay writer calls."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from typing import TYPE_CHECKING, Final

from .hook_server_registry import SERVERS, SERVERS_LOCK
from .library_call_deadline import AFTER_LIBRARY_REPLY
from .native_resident_client_pool import background_resident_lane, background_resident_requests

if TYPE_CHECKING:
    from pathlib import Path

    from .resident_evidence_client import ResidentEvidenceClient

BACKGROUND_LABEL: Final = "hook_evidence_writer_drain"
_LOGGER: Final = logging.getLogger(__name__)
HOOK_EVIDENCE_EFFECTS: ContextVar[tuple[list[dict[str, object]], bool] | None] = ContextVar(
    "hook_evidence_effects", default=None
)


def worker_fields(phase: str, /, **facts: object) -> dict[str, object]:
    """Serialize host facts in the order the native reader consumes them."""
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    layout = EVIDENCE_DELIVERY["writer"]["worker_fields"][phase]
    for name, (source, key) in layout.get("links", {}).items():
        record = facts[source]
        facts[name] = record.get(key) if isinstance(record, Mapping) else None
    clear = layout["clear_if"]
    return {
        name: None if name in clear and facts[clear[name]] else facts[name]
        for name in layout["order"]
        if name not in layout["omit_false"] or facts[name]
    }


def frame_edge_facts(edge: str, fields: Mapping[str, object]) -> bool:
    """Preserve the compact field order negotiated with the daemon."""
    context = HOOK_EVIDENCE_EFFECTS.get()
    if context is None or not context[1]:
        return False
    context[0].append({"edge": edge, "fields": fields})
    return True


def _submit_quietly(submit: Callable[..., object], fields: Mapping[str, object]) -> None:
    try:
        submit(**fields)
    except Exception:
        _LOGGER.debug("Hook evidence was not recorded.", exc_info=True)


def dispatch_hook_evidence(method: str, fields: Mapping[str, object], submit: Callable[..., object]) -> None:
    """Frame evidence for the daemon or send it directly to the native writer."""
    effects = HOOK_EVIDENCE_EFFECTS.get()
    if effects is not None:
        effects[0].append({"method": method, "fields": dict(fields)})
    elif (pending := AFTER_LIBRARY_REPLY.get()) is not None:
        snapshot = dict(fields)
        pending.append(lambda: _submit_quietly(submit, snapshot))
    else:
        _submit_quietly(submit, fields)


def writer_methods() -> Mapping[str, str]:
    from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY

    return EVIDENCE_DELIVERY["writer"]["dispatch"]


def dispatch_writer(writer: object, phase: str, fields: Mapping[str, object]) -> bool:
    method = writer_methods()[phase]
    submit = getattr(writer, method, None)
    if not callable(submit):
        return False
    dispatch_hook_evidence(method, fields, submit)
    return True


def submit_dispatched_evidence(guard_home: Path, args: Mapping[str, object]) -> None:
    """Deliver an unchanged fallback submission for the native daemon."""
    method, fields = args.get("method"), args.get("fields")
    if not isinstance(method, str) or not isinstance(fields, dict):
        return
    name = next((key for key in writer_methods().values() if key == method), None)
    if name is None:
        return
    submit = getattr(_dispatched_writer(guard_home), name, None)
    if callable(submit):
        with background_resident_requests(BACKGROUND_LABEL), background_resident_lane():
            _submit_quietly(submit, fields)


def _dispatched_writer(guard_home: Path) -> ResidentEvidenceClient | None:
    with SERVERS_LOCK:
        server = SERVERS.get(str(guard_home))
    return server.hook_worker.activity_writer if server is not None else None
