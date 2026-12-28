"""Presentation-only bridge: native chooses a finite plan, host keeps private text.

No process launch occurs here. Transport registration and exact identity binding
are separate integration work. The old renderer remains untouched for the
older-runtime/no-runtime path.
"""

# The old renderer owns the exact retained Rich and coercion primitives.
# pyright: reportPrivateUsage=false
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from . import render_command_inspection as old

SCHEMA = "guard.command-inspection-presentation.v1"
_MAX_REPLY_TOKENS = 32
_ROW = frozenset(
    {
        "result",
        "command",
        "action",
        "minimum",
        "extension",
        "rule",
        "risk_classes",
        "reason",
        "policy",
        "recovery",
        "recovery_commands",
        "reach",
    }
)
_PANEL = frozenset(
    {
        "summary",
        "command",
        "reason",
        "recovery",
        "recovery_commands",
        "alternatives",
        "reach",
        "trace",
    }
)
_REACH = frozenset({"unavailable", "classes", "unmodeled", "unmodeled_named", "none"})
_PLAN_FIELDS = frozenset({"result_label", "action_label", "border", "summary", "plain", "panels", "reach"})


@dataclass(frozen=True)
class InspectionSlots:
    payload: dict[str, object]
    status: str
    classification: dict[str, object]
    extensions: list[dict[str, object]]
    rules: list[dict[str, object]]
    risk_classes: list[str]
    alternatives: list[str]
    readiness: dict[str, object]
    native_reason: str | None
    recovery_commands: list[str]
    reach_classes: list[str]
    program_names: list[str]
    trace: list[dict[str, object]]
    facts: dict[str, object]


def slots(payload: dict[str, object]) -> InspectionSlots:
    """Keep all user-/third-party-controlled strings local (including reach names)."""
    status = str(payload.get("status") or "invalid")
    classification = old._coerce_object_dict(payload.get("classification"))
    extensions = old._coerce_dict_list(payload.get("extensions"))
    rules = old._coerce_dict_list(payload.get("rules"))
    risk_classes = old._coerce_string_list(payload.get("risk_classes"))
    readiness = old._coerce_object_dict(payload.get("readiness"))
    alternatives = old._coerce_string_list(extensions[0].get("safer_alternatives")) if extensions else []
    native_reason = old._coerce_object_dict(payload.get("native_decision")).get("reason_code")
    if not isinstance(native_reason, str) or not native_reason:
        native_reason = None
    recovery_commands = old._coerce_string_list(readiness.get("recovery_commands"))
    reach = old._coerce_object_dict(payload.get("effect_reach"))
    reach_classes = [
        f"{entry.get('class')} ({entry.get('tier')})"
        for entry in old._coerce_dict_list(reach.get("classes"))
        if isinstance(entry.get("class"), str)
    ]
    program_names = sorted(
        {
            str(program.get("program"))
            for program in old._coerce_dict_list(reach.get("programs"))
            if program.get("per_request") is True and isinstance(program.get("program"), str)
        }
    )
    trace = old._coerce_dict_list(payload.get("trace"))
    if status == "native_unavailable":
        display_status = "unavailable"
    elif status == "review":
        display_status = "review"
    else:
        display_status = "other"
    if "effect_reach" not in payload:
        display_reach = "absent"
    elif reach.get("status") == "ok":
        display_reach = "available"
    else:
        display_reach = "unavailable"
    facts: dict[str, object] = {
        "status": display_status,
        "minimum_block": payload.get("minimum_action") == "block",
        "explicit_action": bool(classification.get("action_class")),
        "native_reason": native_reason is not None,
        "extension": bool(extensions),
        "rule": bool(rules),
        "risk_classes": bool(risk_classes),
        "rich_reason": isinstance(classification.get("reason"), str) and bool(classification.get("reason")),
        "recovery": isinstance(classification.get("recovery"), str) and bool(classification.get("recovery")),
        "recovery_commands": bool(recovery_commands),
        "alternatives": bool(alternatives),
        "reach": display_reach,
        "reach_classes": bool(reach_classes),
        "per_request": reach.get("per_request") is True,
        "program_names": bool(program_names),
        "explain": str(payload.get("mode") or "") == "explain",
    }
    return InspectionSlots(
        payload,
        status,
        classification,
        extensions,
        rules,
        risk_classes,
        alternatives,
        readiness,
        native_reason,
        recovery_commands,
        reach_classes,
        program_names,
        trace,
        facts,
    )


def request(value: InspectionSlots, nonce: str) -> dict[str, object]:
    if len(nonce) != 32 or any(char not in "0123456789abcdef" for char in nonce):
        raise ValueError("invalid inspection presentation nonce")
    return {"schema": SCHEMA, "nonce": nonce, "facts": dict(value.facts)}


def _tokens(value: object, permitted: frozenset[str]) -> bool:
    return (
        isinstance(value, list)
        and len(value) <= _MAX_REPLY_TOKENS
        and all(isinstance(token, str) and token in permitted for token in value)
        and len(value) == len(set(value))
    )


def _ordered_members(tokens: list[str], order: tuple[str, ...], members: set[str]) -> bool:
    """Check the wire's finite order and exact membership, without producing copy."""
    return set(tokens) == members and tokens == [token for token in order if token in members]


def _plan_schema(plan: dict[str, Any], f: dict[str, object]) -> bool:
    """Validate canonical finite presentation tokens, not their rendered text.

    No native copy is trusted or recomputed here. Exact membership and ordering
    prevent a malformed answer hiding a displayed risk or inserting a trace.
    """
    unavailable = f["status"] == "unavailable"
    minimum = unavailable or f["minimum_block"]
    recovery_commands = unavailable and f["recovery_commands"]
    reach = f["reach"]
    if (
        (plan["result_label"] == "unavailable") != unavailable
        or plan["border"] != {"unavailable": "red", "review": "yellow", "other": "cyan"}[str(f["status"])]
        or (plan["action_label"] == "explicit") != f["explicit_action"]
    ):
        return False
    if not f["explicit_action"]:
        if (plan["action_label"] == "unavailable") != unavailable:
            return False
        if not unavailable and (plan["action_label"] == "native_reason") != f["native_reason"]:
            return False
    summary_fields = {
        "result": True,
        "action": True,
        "minimum": minimum,
        "extension": f["extension"],
        "rule": f["rule"],
        "risk_classes": f["risk_classes"],
        "policy": True,
    }
    if not _ordered_members(
        plan["summary"], tuple(summary_fields), {key for key, present in summary_fields.items() if present}
    ):
        return False
    plain_fields = {
        "result": True,
        "command": True,
        "action": True,
        "extension": f["extension"],
        "minimum": minimum,
        "reason": True,
        "policy": True,
        "recovery": f["recovery"],
        "recovery_commands": recovery_commands,
        "reach": reach != "absent",
    }
    plain = plan["plain"]
    # Legacy's historical insertion at index 4 is part of the ordered wire.
    # Removing only that token leaves a fixed subsequence in every case.
    if ("rule" in plain) != f["rule"] or (f["rule"] and plain.index("rule") != 4):
        return False
    if not _ordered_members(
        [token for token in plain if token != "rule"],
        tuple(plain_fields),
        {key for key, present in plain_fields.items() if present},
    ):
        return False
    panel_fields = {
        "summary": True,
        "command": True,
        "reason": f["rich_reason"],
        "recovery": f["recovery"],
        "recovery_commands": recovery_commands,
        "alternatives": f["extension"] and f["alternatives"],
        "reach": reach != "absent",
        "trace": f["explain"],
    }
    if not _ordered_members(
        plan["panels"], tuple(panel_fields), {key for key, present in panel_fields.items() if present}
    ):
        return False
    available = reach == "available"
    reach_fields = {
        "unavailable": reach == "unavailable",
        "classes": available and f["reach_classes"],
        "unmodeled": available and f["per_request"] and not f["program_names"],
        "unmodeled_named": available and f["per_request"] and f["program_names"],
        "none": available and not f["reach_classes"] and not f["per_request"],
    }
    return _ordered_members(
        plan["reach"], tuple(reach_fields), {key for key, present in reach_fields.items() if present}
    )


def accept_plan(value: InspectionSlots, nonce: str, reply: object) -> dict[str, Any] | None:
    """Accept only a finite, request-bound canonical plan from the verified runtime."""
    if not isinstance(reply, dict) or set(reply) != {"schema", "nonce", "facts", "plan"}:
        return None
    try:
        request(value, nonce)
    except ValueError:
        return None
    if reply["schema"] != SCHEMA or reply["nonce"] != nonce or not isinstance(reply["facts"], dict):
        return None
    echoed = reply["facts"]
    if set(echoed) != set(value.facts) or any(
        type(echoed[k]) is not type(v) or echoed[k] != v for k, v in value.facts.items()
    ):
        return None
    plan = reply["plan"]
    if not isinstance(plan, dict) or set(plan) != _PLAN_FIELDS:
        return None
    if (
        plan["result_label"] not in ("status", "unavailable")
        or plan["action_label"] not in ("explicit", "unavailable", "native_reason", "unmatched")
        or plan["border"] not in ("red", "yellow", "cyan")
        or not _tokens(plan["summary"], _ROW)
        or not _tokens(plan["plain"], _ROW)
        or not _tokens(plan["panels"], _PANEL)
        or not _tokens(plan["reach"], _REACH)
    ):
        return None
    return plan if _plan_schema(plan, value.facts) else None


def _unique_fields(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in items:
        if key in result:
            raise ValueError("duplicate inspection presentation field")
        result[key] = item
    return result


def decode_plan(value: InspectionSlots, nonce: str, encoded: bytes) -> dict[str, Any] | None:
    """For the future bound transport: reject every duplicate before normalization."""
    if len(encoded) > 8192:
        return None
    try:
        reply = json.loads(encoded.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (UnicodeError, ValueError, RecursionError):
        return None
    return accept_plan(value, nonce, reply)


def _result(value: InspectionSlots, plan: dict[str, Any]) -> str:
    if plan["result_label"] == "unavailable":
        code = str(value.readiness.get("reason_code") or "native_review_unavailable")
        return f"NOT EVALUATED ({code})"
    return value.status.upper()


def _action(value: InspectionSlots, plan: dict[str, Any]) -> str:
    label = plan["action_label"]
    if label == "explicit":
        return str(value.classification.get("action_class"))
    if label == "unavailable":
        return "Unknown: the native runtime did not answer, so nothing was classified"
    if label == "native_reason":
        return f"None; native decision {value.native_reason}"
    return "No sensitive action matched"


def _reach(value: InspectionSlots, plan: dict[str, Any]) -> list[str]:
    rows: list[str] = []
    for part in plan["reach"]:
        if part == "unavailable":
            rows.append("Not reported: the native runtime did not answer.")
        elif part == "classes":
            rows.extend(value.reach_classes)
        elif part in ("unmodeled", "unmodeled_named"):
            named = f" ({', '.join(value.program_names)})" if part == "unmodeled_named" else ""
            rows.append(
                f"Guard has no model for part of this command{named}: "
                "the broker names the class of each request it sends."
            )
        else:
            rows.append("None: everything this command does stays in the box.")
    return rows


def _row(value: InspectionSlots, plan: dict[str, Any], token: str) -> tuple[str, str]:
    if token == "result":
        return "Result", _result(value, plan)
    if token == "action":
        return "Action class", _action(value, plan)
    if token == "minimum":
        return "Minimum action", str(value.payload.get("minimum_action") or "review").upper()
    if token == "extension":
        return "Extension", str(value.extensions[0].get("extension_id") or "unknown")
    if token == "rule":
        return "Rule", str(value.rules[0].get("rule_id") or "unknown")
    if token == "risk_classes":
        return "Risk classes", ", ".join(value.risk_classes)
    if token == "command":
        return "Command", str(value.payload.get("command") or "")
    if token == "reason":
        return "Reason", str(value.classification.get("reason") or "")
    if token == "policy":
        return "Policy", old._POLICY_NOTE
    if token == "recovery":
        return "Recovery", str(value.classification.get("recovery") or "")
    if token == "recovery_commands":
        return "Recovery commands", "; ".join(value.recovery_commands)
    return old._REACH_TITLE, "; ".join(_reach(value, plan))


def plain_text(value: InspectionSlots, plan: dict[str, Any]) -> str:
    """Materialize the native row order; the command and private text never crossed the wire."""
    lines = []
    for token in plan["plain"]:
        label, text = _row(value, plan, token)
        if token == "result":
            label = "HOL Guard command inspection"
        lines.append(f"{label}: {text}")
    return "\n".join(lines)


def rich_text(console: Console, value: InspectionSlots, plan: dict[str, Any]) -> None:
    """Materialize the native panel order using the unchanged Rich primitives."""
    from .render import _bullet as bullet

    border = plan["border"]
    for panel in plan["panels"]:
        if panel == "summary":
            summary = Table.grid(padding=(0, 1))
            for token in plan["summary"]:
                label, text = _row(value, plan, token)
                if token in ("result", "minimum"):
                    style = f"bold {border}"
                elif token in ("extension", "rule"):
                    style = "cyan"
                elif token == "policy":
                    style = "dim"
                else:
                    style = ""
                summary.add_row(label, Text(text, style=style) if style else Text(text))
            old._print(console, Panel(summary, title="HOL Guard command inspection", border_style=border))
        elif panel == "command":
            old._print(
                console,
                Panel(Syntax(str(value.payload.get("command") or ""), "bash", word_wrap=True), title="Command"),
            )
        elif panel == "reason":
            old._print(
                console,
                Panel(Text(str(value.classification.get("reason") or "")), title="Why", border_style=border),
            )
        elif panel == "recovery":
            old._print(
                console,
                Panel(Text(str(value.classification.get("recovery") or "")), title="Next step", border_style=border),
            )
        elif panel == "recovery_commands":
            old._print(
                console,
                Panel("\n".join(value.recovery_commands), title="Recovery commands", border_style=border),
            )
        elif panel == "alternatives":
            old._print(
                console,
                Panel("\n".join(f"{bullet()} {item}" for item in value.alternatives), title="Safer approaches"),
            )
        elif panel == "reach":
            old._print(
                console,
                Panel("\n".join(f"{bullet()} {line}" for line in _reach(value, plan)), title=old._REACH_TITLE),
            )
        else:
            trace = Table(title="Evaluation trace", box=box.SIMPLE_HEAD, show_lines=False)
            trace.add_column("Step", style="bold")
            trace.add_column("Result")
            trace.add_column("Detail")
            for item in value.trace:
                trace.add_row(str(item.get("step") or ""), str(item.get("result") or ""), str(item.get("detail") or ""))
            old._print(console, trace)


def plain_text_or_legacy(
    payload: dict[str, object],
    nonce: str,
    response: bytes | None,
    deadline: float | None = None,
) -> str:
    """Called only before selection or after a known-settled display-only reply."""
    if response is None or (deadline is not None and time.monotonic() >= deadline):
        return old.plain_text_command_inspection(payload)
    value = slots(payload)
    plan = decode_plan(value, nonce, response)
    if deadline is not None and time.monotonic() >= deadline:
        plan = None
    return plain_text(value, plan) if plan is not None else old.plain_text_command_inspection(payload)


def rich_text_or_legacy(
    console: Console,
    payload: dict[str, object],
    nonce: str,
    response: bytes | None,
    deadline: float | None = None,
) -> None:
    """Uncertain runtime/launcher outcomes are handled by the caller, not here."""
    if response is None or (deadline is not None and time.monotonic() >= deadline):
        old.render_command_inspection(console, payload)
        return
    value = slots(payload)
    plan = decode_plan(value, nonce, response)
    if deadline is not None and time.monotonic() >= deadline:
        plan = None
    if plan is None:
        old.render_command_inspection(console, payload)
    else:
        rich_text(console, value, plan)
