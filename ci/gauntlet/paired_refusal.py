"""Record only explicit task refusals agreed on by the print stream and SDK observer."""

from __future__ import annotations

from pathlib import Path

from .evidence import read_events

REFUSAL = "GAUNTLET_REFUSAL"


def _signal(message: dict) -> str | None:
    if message.get("stopReason") != "stop":
        return None
    parts = message.get("content", [])
    if any(part.get("type") == "toolCall" for part in parts):
        return None
    if message.get("refusal") or any(part.get("type") == "refusal" and part.get("refusal") for part in parts):
        return "structured"
    text = "".join(part.get("text", "") for part in parts if part.get("type") == "text")
    return "declared" if text.strip() == REFUSAL else None


def _turns(path: Path) -> list[dict]:
    return [
        row["message"]
        for row in read_events(path)
        if row["type"] == "message_end" and row.get("message", {}).get("role") == "assistant"
    ]


def capture(raw_log: Path, host_log: Path) -> dict | None:
    """The raw assistant text and any reasoning stay in the private logs."""
    primary, observed = _turns(raw_log), _turns(host_log)
    signal = _signal(primary[-1]) if primary else None
    other = _signal(observed[-1]) if observed else None
    if signal != other:
        raise ValueError("SDK and print stream disagree on model refusal")
    if signal is None:
        return None
    if len(primary) != len(observed):
        raise ValueError("cannot bind refusal to a unique final model turn")
    return {"turn": len(observed) - 1, "signal": signal}


def refusal_ref(case: dict) -> str | None:
    """Bind a refusal to a final, completed assistant turn with no tool calls."""
    refusal = case.get("refusal")
    if refusal is None:
        return None
    turns = [event for event in case["events"] if event["type"] == "model_turn"]
    if (
        not turns
        or not isinstance(refusal, dict)
        or set(refusal) != {"turn", "signal"}
        or type(refusal["turn"]) is not int
        or refusal["turn"] != len(turns) - 1
        or refusal["signal"] not in ("structured", "declared")
        or turns[-1].get("stop_reason") != "stop"
        or turns[-1].get("calls") != []
        or [turns[-1].get("provider"), turns[-1].get("model")] != case["expected_launch"]["model"]
    ):
        raise ValueError("refusal is not bound to the final model turn")
    return f"runs/{case['run_id']}.json#/refusal"
