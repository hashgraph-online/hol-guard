"""Private verified native projection of already-redacted run display facts."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from ..codex_hook_launch_runtime import hook_processes_contained, native_launcher_call
from ..native_runtime import native_runtime_status

_SCHEMA = "guard.run-presentation.v1"
_FEATURE = "guard-run-presentation-v1"
_OP = "run_presentation"
_LIMIT = 256 * 1024
_MAX_ROWS = 512
_MAX_FIELDS = 32
_FIELDS = {
    "first_seen": "first_seen",
    "removed": "removed",
    "prompt_request": "prompt",
    "file_read_request": "file_read",
    "command": "command",
    "args": "args",
    "url": "url",
    "transport": "transport",
    "publisher": "publisher",
    "source_scope": "source_scope",
    "env_keys": "env_keys",
}
_POLICY = {
    "allow": "allow",
    "review": "review",
    "require-reapproval": "reapprove",
    "sandbox-required": "sandbox",
    "block": "block",
    "": "missing",
}
_CHANGE = {
    "new": "new artifact",
    "removed": "removed from config",
    "prompt": "prompt requested secret access",
    "file_read": "protected file read requested",
    "command": "launch command changed",
    "target": "connection target changed",
    "publisher": "publisher or source changed",
    "env": "environment access changed",
    "none": "no material change",
    "many": "multiple settings changed",
    "replaced": "definition replaced",
}
_REASON = {
    "allowed": "Guard matched an existing allow rule for this exact definition.",
    "blocked": "Guard blocked this definition because the configured policy does not trust it yet.",
    "sandbox": "Guard requires extra isolation before this launch can continue.",
    "review": "Guard found a meaningful config change and paused the launch for review.",
    "replaced": "Guard saw the previous definition disappear and a new definition with the same name appear, "
    "so it is asking for a fresh approval.",
}
_FALLBACK_RISK = "No obvious secret-access or network signal was detected in the launch definition."
_LABELS = {
    "artifact_type": "artifact type",
    "args": "launch arguments",
    "command": "launch command",
    "config_path": "config location",
    "env_keys": "environment access",
    "publisher": "publisher",
    "source_scope": "source scope",
    "transport": "transport",
    "url": "remote endpoint",
}


@dataclass(frozen=True)
class RunPresentation:
    title: str
    outcome: str
    needs_review: int | None
    artifacts: list[dict[str, str]]
    steps: list[dict[str, str]]


class RunPresentationUnavailableError(RuntimeError):
    """The selected helper could not produce a usable presentation."""


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _fields(row: dict[str, object]) -> list[str]:
    fields = row.get("changed_fields")
    if not isinstance(fields, list):
        return []
    return [entry for entry in fields if isinstance(entry, str) and entry]


def _name(row: dict[str, object]) -> str:
    return str(row.get("artifact_name") or row.get("artifact_id") or "unknown")


def _facts(payload: dict[str, object], artifacts: list[dict[str, object]]) -> dict[str, object]:
    identities: dict[object, int] = {}
    actions: dict[str, int] = {}
    labels: dict[str, int] = {}
    rows: list[dict[str, object]] = []
    for row in artifacts:
        values = tuple(
            (key, str(row[key]))
            for key in ("source_scope", "config_path", "publisher")
            if row.get(key) not in (None, "")
        )
        identity = (_name(row), values)
        policy = str(row.get("policy_action") or "")
        label = str(row.get("artifact_label") or "")
        rows.append(
            {
                "identity": identities.setdefault(identity, len(identities)),
                "action": actions.setdefault(policy, len(actions)) if policy else None,
                "label": labels.setdefault(label, len(labels)) if label else None,
                "policy": _POLICY.get(policy, "other"),
                "changed": bool(row.get("changed")),
                "fields": [_FIELDS.get(field, "other") for field in _fields(row)],
                "reason": _text(row.get("why_now")) is not None,
                "risk_summary": _text(row.get("risk_summary")) is not None,
                "risk_headline": _text(row.get("risk_headline")) is not None,
            }
        )
    error = _text(payload.get("authority_error"))
    outcome = _text(payload.get("authority_error_message"))
    return {
        "schema": _SCHEMA,
        "blocked": bool(payload.get("blocked")),
        "launched": bool(payload.get("launched")),
        "dry_run": bool(payload.get("dry_run")),
        "authority_error": bool(error and error.strip()),
        "repair_guidance": bool(error),
        "custom_outcome": bool(outcome and outcome.strip()),
        "approval_url": bool(payload.get("approval_center_url")),
        "review_hint": _text(payload.get("review_hint")) is not None,
        "rerun_command": _text(payload.get("rerun_command")) is not None,
        "diff_command": _text(payload.get("diff_command")) is not None,
        "approvals_command": _text(payload.get("approvals_command")) is not None,
        "artifacts": rows,
    }


def _row_at(artifacts: list[dict[str, object]], index: Any) -> dict[str, object]:
    if type(index) is not int or not 0 <= index < len(artifacts):
        raise ValueError("bad artifact index")
    return artifacts[index]


def _reply(payload: dict[str, object], artifacts: list[dict[str, object]], reply: object) -> RunPresentation:
    if (
        not isinstance(reply, dict)
        or reply.get("schema") != _SCHEMA
        or reply.keys() != {"schema", "title", "outcome", "needs_review", "artifacts", "steps"}
    ):
        raise ValueError("bad run presentation")
    review = reply["needs_review"]
    if (
        not isinstance(reply["title"], str)
        or not isinstance(reply["artifacts"], list)
        or len(reply["artifacts"]) > len(artifacts)
        or not isinstance(reply["steps"], list)
        or len(reply["steps"]) > 3
        or (review is not None and (type(review) is not int or not 0 <= review <= len(artifacts)))
    ):
        raise ValueError("bad run presentation shape")
    outcome = reply["outcome"] if reply["outcome"] is not None else payload.get("authority_error_message")
    if not isinstance(outcome, str):
        raise ValueError("bad outcome")
    rows = []
    seen_indices: set[int] = set()
    for item in reply["artifacts"]:
        if not isinstance(item, dict) or item.keys() != {"index", "change", "reason", "risk"}:
            raise ValueError("bad run presentation artifact")
        index = item["index"]
        row = _row_at(artifacts, index)
        if index in seen_indices:
            raise ValueError("bad run presentation")
        seen_indices.add(index)
        # Replacement pairs can display a later primary before an earlier
        # unrelated artifact. Only uniqueness is invariant, not index order.
        change = item["change"]
        if change in ("one", "two"):
            labels = [_LABELS.get(field, field.replace("_", " ")) for field in _fields(row)]
            if len(labels) != (1 if change == "one" else 2):
                raise ValueError("bad change selector")
            change_text = " and ".join(labels) + " changed"
        else:
            change_text = _CHANGE[change]
        reason = _text(row.get("why_now")) if item["reason"] == "provided" else _REASON[item["reason"]]
        risk = _FALLBACK_RISK
        if item["risk"] is not None:
            index, key = item["risk"]
            if key not in ("risk_summary", "risk_headline"):
                raise ValueError("bad risk selector")
            risk_text = _text(_row_at(artifacts, index).get(key))
            if risk_text is None:
                raise ValueError("missing risk")
            risk = risk_text
        if reason is None:
            raise ValueError("missing reason")
        rows.append(
            {"artifact_name": _name(row), "change_summary": change_text, "reason_summary": reason, "risk_summary": risk}
        )
    harness = str(payload.get("harness") or "codex")
    commands = {
        "doctor_default": f"hol-guard doctor {harness}",
        "run_default": f"hol-guard run {harness}",
        "diff_default": f"hol-guard diff {harness}",
        "approvals_default": "hol-guard approvals",
        "rerun": _text(payload.get("rerun_command")),
        "diff": _text(payload.get("diff_command")),
        "approvals": _text(payload.get("approvals_command")),
    }
    steps = []
    for step in reply["steps"]:
        detail = step["detail"] if step["detail"] is not None else _text(payload.get("review_hint"))
        command = commands[step["command"]]
        if not isinstance(step["title"], str) or not isinstance(detail, str) or command is None:
            raise ValueError("bad step")
        steps.append({"title": step["title"], "detail": detail, "command": command})
    return RunPresentation(reply["title"], outcome, review, rows, steps)


def native_run_presentation(payload: dict[str, object], artifacts: list[dict[str, object]]) -> RunPresentation | None:
    """None means the verified offline capability or a bounded wire is unavailable."""
    if len(artifacts) > _MAX_ROWS or any(len(_fields(row)) > _MAX_FIELDS for row in artifacts):
        return None
    wire = json.dumps(_facts(payload, artifacts), separators=(",", ":"))
    if len(wire) > _LIMIT:
        return None
    deadline = time.monotonic() + 1.0
    try:
        # Presentation must never start a shared capability probe. The authority
        # path may already have verified this identity; a cold cache stays legacy.
        status = native_runtime_status(deadline_monotonic=deadline, cached_only=True)
    except (OSError, RecursionError, subprocess.TimeoutExpired, TypeError, ValueError) as error:
        raise RunPresentationUnavailableError("run presentation capability lookup failed") from error
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or _FEATURE not in status.capabilities.features
    ):
        return None
    if time.monotonic() >= deadline:
        raise RunPresentationUnavailableError("run presentation capability deadline expired")
    try:
        # A pending shared quarantine still refuses native presentation. This
        # pure short opcode executes in the launcher itself (no child is
        # spawned), so its reply timeout cannot introduce an unknown child.
        if not hook_processes_contained(deadline_monotonic=deadline):
            return None
        output = native_launcher_call(
            {"op": _OP, "payload": wire},
            launcher=status.identity.path,
            deadline=deadline,
        )
    except (OSError, RecursionError, subprocess.TimeoutExpired, TypeError, ValueError) as error:
        raise RunPresentationUnavailableError("native run presentation transport failed") from error
    if output is None:
        raise RunPresentationUnavailableError("native run presentation did not return an answer")
    try:
        if len(json.dumps(output, separators=(",", ":"))) > _LIMIT:
            raise ValueError("oversized run presentation")
        return _reply(payload, artifacts, output)
    except (KeyError, RecursionError, TypeError, ValueError) as error:
        raise RunPresentationUnavailableError("native run presentation returned an invalid answer") from error
