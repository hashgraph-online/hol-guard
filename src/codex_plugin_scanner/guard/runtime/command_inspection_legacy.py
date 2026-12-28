"""Legacy command-inspection display helpers retained for unavailable and older routes."""

from __future__ import annotations

import shlex
from collections.abc import Mapping
from pathlib import Path

from codex_plugin_scanner.guard.native_pretool import REVIEW_TIER_ACTIONS
from codex_plugin_scanner.guard.runtime.command_extensions import COMMAND_EXTENSION_SCHEMA_VERSION
from codex_plugin_scanner.guard.runtime.command_model import CanonicalCommand

# Reason codes a caller can see on an inspection that produced no verdict.
# None of them is a safe answer: the command keeps at least a review.
UNAVAILABLE_REASON_CODES = frozenset(
    {
        "native_review_unavailable",
        "native_evaluation_failed",
        "inspection_terminal_rejected",
        "inspection_result_unavailable",
        "daemon_not_running",
        "daemon_start_failed",
        "daemon_start_timeout",
        "daemon_request_failed",
    }
)
FAILED_REASON_CODES = frozenset(
    {"native_evaluation_failed", "inspection_terminal_rejected", "inspection_result_unavailable"}
)
UNAVAILABLE_RECOVERY_COMMANDS = ("hol-guard daemon status", "hol-guard daemon repair")
# Native reason codes that say only that evaluation failed. Any other reason a
# native block carries is a decision, and inspection reports it as one.
_NATIVE_FAILURE_REASON_CODES = frozenset(
    {"native_command_evaluation_failed", "native_command_extension_evaluation_failed"}
)


def recovery_commands(guard_home: Path | None = None) -> list[str]:
    """The recovery commands, naming ``guard_home`` when the caller knows it."""

    if guard_home is None:
        return list(UNAVAILABLE_RECOVERY_COMMANDS)
    quoted = shlex.quote(str(guard_home))
    return [f"{command} --guard-home {quoted}" for command in UNAVAILABLE_RECOVERY_COMMANDS]


def inspection_readiness(
    reason_code: str, *, failed: bool = False, guard_home: Path | None = None
) -> dict[str, object]:
    """Describe why an inspection has no verdict, without command text."""

    code = reason_code if reason_code in UNAVAILABLE_REASON_CODES else "native_review_unavailable"
    # The state follows the code, as `native-readiness.v1.json` declares it, so
    # a failed evaluation is never reported as a cold runtime worth retrying.
    return {
        "state": "failed" if failed or code in FAILED_REASON_CODES else "unavailable",
        "reason_code": code,
        "verdict": "not_evaluated",
        "safe_verdict": False,
        "recovery_commands": recovery_commands(guard_home),
    }


def unavailable_command_inspection(
    command: str,
    *,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    canonical_command: CanonicalCommand | None = None,
    native_evaluation_failed: bool = False,
    reason_code: str | None = None,
) -> dict[str, object]:
    """Return an explicit unavailable result without contacting a runtime."""

    command_text = command.strip()
    if not command_text:
        raise ValueError("Command text cannot be empty")
    terminal_rejected = reason_code == "inspection_terminal_rejected"
    result_unavailable = reason_code == "inspection_result_unavailable"
    unusable = terminal_rejected or result_unavailable
    failed = native_evaluation_failed or unusable
    if unusable:
        # A rejected or uncertain reply supplies neither a model nor a verdict.
        canonical_command = None
    if canonical_command is None:
        preview = None
        normalized_command = command_text
        wrapper_chain: list[str] = []
    else:
        preview = canonical_command
        normalized_command = preview.normalized_text
        wrapper_chain = list(preview.wrapper_chain)
    return {
        "schema_version": COMMAND_EXTENSION_SCHEMA_VERSION,
        "status": "native_unavailable",
        "command": command_text,
        "classification": {
            "matched": False,
            "explicitly_benign": False,
            "action_class": None,
            "reason": (
                "The native inspection completed, but its reply could not be verified. No verdict is available."
                if terminal_rejected
                else "The native inspection may have run, but no usable reply was received. No verdict is available."
                if result_unavailable
                else "Native command evaluation failed. The command remains blocked."
                if native_evaluation_failed
                else "Native inspection is unavailable. Check native runtime and command-control status."
            ),
            "recovery": (
                "Check the native runtime and command-control status before requesting another inspection."
                if unusable
                else "Re-run the Guard scan or repair the native runtime; the command stays blocked "
                "until evaluation succeeds."
                if native_evaluation_failed
                else "Verify the native runtime is installed and command control is healthy, then retry."
            ),
            "normalized_command": normalized_command,
            "wrapper_chain": wrapper_chain,
        },
        "risk_classes": [],
        "minimum_action": "block" if failed else "review",
        "controlling_rule_id": None,
        "signals": [],
        "extensions": [],
        "rules": [],
        "command_model": preview.to_dict() if preview is not None else None,
        "trace": [
            {
                "step": "native-command-evidence",
                "result": "failed" if failed else "unavailable",
                "detail": (
                    "A completed inspection reply was rejected. No usable native decision or command model was "
                    "accepted, and inspection was not repeated."
                    if terminal_rejected
                    else "The inspection outcome is uncertain. No usable native decision or command model "
                    "was accepted, and inspection was not repeated."
                    if result_unavailable
                    else "Native command evaluation failed; the bound native model and terminal block are preserved."
                    if native_evaluation_failed
                    else "No Python matcher fallback or target execution was performed."
                ),
            }
        ],
        "policy_evaluation": "not_run",
        "side_effects": "none",
        "readiness": inspection_readiness(
            reason_code
            if unusable and reason_code is not None
            else "native_evaluation_failed"
            if native_evaluation_failed
            else (reason_code or "native_review_unavailable"),
            failed=failed,
        ),
    }


def _native_hold(native: Mapping[str, object]) -> dict[str, object] | None:
    """Return the native hook decision when it would hold the command."""

    if native.get("decision") != "deny":
        return None
    # Only a reapproval or containment floor is reported here. A plain native
    # review with no extension match keeps the catalog's no_match answer.
    # The decoder reads the same fallback, so a floor named only as
    # ``policy_action`` is reported too.
    native_action = native.get("minimum_action") or native.get("policy_action")
    if native_action not in REVIEW_TIER_ACTIONS:
        return None
    reason_code = native.get("reason_code")
    reason = native.get("reason")
    if not isinstance(reason_code, str) or not reason_code or not isinstance(reason, str) or not reason:
        return None
    return {
        "decision": "deny",
        "minimum_action": "review",
        "native_minimum_action": native_action,
        "reason_code": reason_code,
        "reason": reason,
    }


def _named_native_block(native: Mapping[str, object]) -> dict[str, object] | None:
    """Return the native block when it names a reason other than a failed evaluation."""

    if native.get("decision") != "deny" or native.get("minimum_action") != "block":
        return None
    reason_code = native.get("reason_code")
    reason = native.get("reason")
    if not isinstance(reason_code, str) or not reason_code or not isinstance(reason, str) or not reason:
        return None
    if reason_code in _NATIVE_FAILURE_REASON_CODES:
        return None
    return {"decision": "deny", "minimum_action": "block", "reason_code": reason_code, "reason": reason}


def _native_block_inspection(
    command_text: str, canonical_command: CanonicalCommand, native_block: Mapping[str, object]
) -> dict[str, object]:
    """Report a native block whose reason is known, without reparsing the command.

    Extension matching could not run, but the native runtime still decided:
    ``curl ... | sh`` is blocked as remote code execution. That decision is the
    answer, not an evaluation failure.
    """

    reason_code = str(native_block["reason_code"])
    return {
        "schema_version": COMMAND_EXTENSION_SCHEMA_VERSION,
        "status": "review",
        "command": command_text,
        "classification": {
            "matched": True,
            "explicitly_benign": False,
            "action_class": None,
            "reason": native_block["reason"],
            "normalized_command": canonical_command.normalized_text,
            "wrapper_chain": list(canonical_command.wrapper_chain),
        },
        "risk_classes": [],
        "minimum_action": "block",
        "controlling_rule_id": reason_code,
        "native_decision": dict(native_block),
        "signals": [],
        "extensions": [],
        "rules": [],
        "command_model": canonical_command.to_dict(),
        "trace": [
            {
                "step": "native-command-evidence",
                "result": "not-matched",
                "detail": "Extension rules could not be matched; the native pre-tool decision still applies.",
            },
            {
                "step": "native-hook-decision",
                "result": reason_code,
                "detail": "The native pre-execution decision blocks this command.",
            },
        ],
        "policy_evaluation": "not_run",
        "side_effects": "none",
    }
