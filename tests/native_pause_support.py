"""Exercise individual native pause operations through the worker transport."""

from typing import Any, NamedTuple

from codex_plugin_scanner.guard.native_hook_review_pause import PauseSelection
from codex_plugin_scanner.guard.native_hook_review_pause import _exchange_pause as exchange


def _exchange_pause(
    store: object, *, only: str, harness: str, inputs: dict[str, object], **facts: Any
) -> dict[str, Any]:
    binding = {key: facts.pop(key, None) for key in ("artifact_id", "tool_name", "launch_target", "identity")}
    selection: dict[str, object] = {
        "only": only,
        "harness": harness,
        "inputs": inputs,
        "binding": binding,
        "claim": facts.pop("claim_saved_approval", False),
        "peek": facts.pop("peek", False),
        "confirm": facts.pop("confirm", False),
        "spend_before_ms": facts.pop("spend_before_ms", None),
    }
    return exchange(store, selection=selection, **facts)


class PausePlan(NamedTuple):
    action: str
    without_reuse: str | None = None


class PausePreview(NamedTuple):
    reuse: str | None
    plan: PausePlan | None
    terminal_reuse: bool = False
    selected_without_spend: bool = False


def native_hook_review_pause_preview(
    store: object, *, select_without_spend: bool = False, select_expired_retry: bool = False, **facts: Any
) -> PausePreview | PauseSelection | None:
    if select_without_spend:
        mode = "inspect"
    elif select_expired_retry:
        mode = "expired"
    elif facts.get("terminal") is not None:
        mode = "terminal"
    else:
        mode = "preview"
    reply = _exchange_pause(store, only=mode, **facts)
    if reply.get("missing"):
        return None
    if reply.get("selected"):
        return PauseSelection(reply["action"], reply["reuse"], reply["response"])
    plan = PausePlan(reply["action"], reply.get("fallback")) if "action" in reply else None
    return PausePreview(reply.get("reuse"), plan, reply.get("terminal", False), reply.get("inspected", False))


def native_hook_review_claimed_selection(store: object, **facts: Any) -> PauseSelection:
    reply = _exchange_pause(store, only="claimed", **facts)
    return PauseSelection(reply["action"], reply["reuse"])


def native_review_settle(store: object, *, spend: bool, require_confirmation: bool = False, **facts: Any) -> str | None:
    reply = _exchange_pause(
        store, inputs={}, only="scalar", claim_saved_approval=spend, confirm=require_confirmation, **facts
    )
    return reply["reuse"]
