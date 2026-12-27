"""Mechanical Python launcher for Rust PreToolUse authority.

This module validates and returns the native decision. It does not parse,
classify, or lower the semantic result. native_command_model only projects
the Rust command model into the Python type and is not a PreToolUse authority.
"""

from __future__ import annotations

import json
import re
import shlex
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .native_resident_client import native_resident_client_failure_code, native_resident_client_request
from .native_runtime import _isolated_environment, _native_error, native_runtime_status
from .native_runtime_resilience import (
    native_record_overload,
    native_record_resident_failure,
    native_record_resident_success,
)
from .runtime_health.reason_codes import record_reason, stable_code

_MAX_REQUEST_BYTES = 64 * 1024
_MAX_RESULT_TEXT = 2_048
_PRETOOL_AUTHORITY_FEATURE = "pre-tool-command-authority-v1"
_PRETOOL_RESULT_KEYS = {
    "schema",
    "version",
    "authority",
    "action",
    "decision",
    "policy_action",
    "minimum_action",
    "reason_code",
    "reason",
    "explicitly_benign",
}
_PRETOOL_ACTION_KEYS = {
    "schema",
    "version",
    "harness",
    "event",
    "action_type",
    "operation",
    "bounded",
    "sensitive_target",
}
_PRETOOL_ACTION_TYPES = {
    "command",
    "file_read",
    "file_write",
    "package",
    "mcp_tool",
    "network",
    "process_service",
    "browser",
    "config",
    "prompt",
    "harness",
    "unknown",
}
_PRETOOL_OPERATIONS = {
    "execute",
    "read",
    "write",
    "install",
    "call",
    "request",
    "start",
    "stop",
    "navigate",
    "set",
    "submit",
    "unknown",
}
_PRETOOL_ACTION_OPERATIONS = {
    "command": {"execute"},
    "file_read": {"read"},
    "file_write": {"write"},
    "package": {"install"},
    "mcp_tool": {"call"},
    "network": {"request"},
    "process_service": {"start", "stop"},
    "browser": {"navigate"},
    "config": {"set"},
    "prompt": {"submit"},
    "harness": {"start", "stop", "set", "read"},
    "unknown": {"unknown"},
}
_POLICY_ACTIONS = {
    "allow",
    "warn",
    "review",
    "require-reapproval",
    "sandbox-required",
    "block",
}
_ALLOWING_POLICY_ACTIONS = {"allow", "warn"}
# The floors a command-string review may answer. Its callers (`command explain`
# and `command test`) report the floor and enforce nothing, so a reapproval or
# containment floor is an answer to show, not a missing one.
_COMMAND_REVIEW_ACTIONS = {"allow", "review", "require-reapproval", "sandbox-required", "block"}
# A reapproval or containment floor is a hold; a reply that pairs one with an
# allow decision is malformed.
REVIEW_TIER_ACTIONS = frozenset({"require-reapproval", "sandbox-required"})
# ``sh [options] -c script`` as the runtime reads it in ``shell_options::carries_script``.
# Matching the raw text keeps an operator, a quoted option or a second word from
# passing as part of the script.
_INLINE_SCRIPT = re.compile(
    r"""
    (?:sh|bash|dash|ash)[ \t]+
    (?:--(?:norc|noprofile)[ \t]+)*
    (?:
        [-+][euxvfCET]+[ \t]+
        | [-+][euxvfCET]*o[ \t]+(?:errexit|nounset|xtrace|verbose|noglob|noclobber|errtrace|functrace|pipefail)[ \t]+
        | [-+][euxvfCET]*O[ \t]+(?:extglob|globstar|failglob|inherit_errexit|lastpipe)[ \t]+
    )*
    -[euxvfCET]*c[euxvfCET]*[ \t]+
    (?P<script>(?:'[^']*' | "(?:[^"\\]|\\.)*" | \\' | [\w./-])+)
    """,
    re.VERBOSE | re.ASCII,
)


def _valid_generic_result_fields(payload: dict[str, Any]) -> bool:
    decision = payload.get("decision")
    policy_action = payload.get("policy_action")
    minimum_action = payload.get("minimum_action")
    reason_code = payload.get("reason_code")
    reason = payload.get("reason")
    if (
        payload.get("schema") != "guard-pre-tool-result.v1"
        or payload.get("version") != 1
        or payload.get("authority") != "rust"
        or not isinstance(decision, str)
        or decision not in {"allow", "deny"}
        or not isinstance(policy_action, str)
        or policy_action not in _POLICY_ACTIONS
        or minimum_action != policy_action
        or not isinstance(reason_code, str)
        or not reason_code
        or len(reason_code) > _MAX_RESULT_TEXT
        or not isinstance(reason, str)
        or not reason
        or len(reason) > _MAX_RESULT_TEXT
        or not isinstance(payload.get("explicitly_benign"), bool)
    ):
        return False
    return payload["explicitly_benign"] == (decision == "allow" and minimum_action == "allow")


def _valid_generic_action(action: dict[str, Any]) -> bool:
    action_type = action.get("action_type")
    operation = action.get("operation")
    if (
        action.get("schema") != "guard-pre-tool-action.v1"
        or action.get("version") != 1
        or action.get("event") != "PreToolUse"
        or not isinstance(action_type, str)
        or action_type not in _PRETOOL_ACTION_TYPES
        or not isinstance(operation, str)
        or operation not in _PRETOOL_OPERATIONS
        or not isinstance(action.get("harness"), str)
        or not action["harness"]
        or len(action["harness"]) > 64
        or len(action["event"]) > 64
        or not isinstance(action.get("bounded"), bool)
        or not isinstance(action.get("sensitive_target"), bool)
    ):
        return False
    return operation in _PRETOOL_ACTION_OPERATIONS[action_type]


def _decode_generic_pre_tool(payload: object) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or set(payload) != _PRETOOL_RESULT_KEYS:
        return None
    action = payload.get("action")
    if not isinstance(action, dict) or set(action) != _PRETOOL_ACTION_KEYS:
        return None
    if not _valid_generic_result_fields(payload) or not _valid_generic_action(action):
        return None
    expected_decision = "allow" if payload["minimum_action"] in _ALLOWING_POLICY_ACTIONS else "deny"
    return payload if payload["decision"] == expected_decision else None


def _model_answers_command(model: dict[str, Any], command: str) -> bool:
    """Whether the reply models ``command``, or the one script an inline shell in it runs.

    The runtime models ``bash -c 'git status'`` as ``git status``. That text is
    accepted only as the literal last word of the requested shell command, so a
    reply about any other command is still refused.
    """
    text = model.get("normalized_text")
    if not isinstance(text, str):
        return False
    if text == command:
        return True
    if model.get("confidence") != "exact":
        return False
    return text == _inline_script(command)


def _inline_script(command: str) -> str | None:
    """The script of ``sh [options] -c script``, or None for any other shape."""
    match = _INLINE_SCRIPT.fullmatch(command)
    if match is None or any(character in command for character in "$`\n\r"):
        return None
    return shlex.split(match["script"])[0].strip() or None


def _decode_pre_tool(payload: object, *, command: str) -> dict[str, Any] | None:
    if isinstance(payload, dict) and "action" in payload:
        return _decode_generic_pre_tool(payload)
    if not isinstance(payload, dict):
        return None
    decision = payload.get("decision")
    action = payload.get("minimum_action") or payload.get("policy_action")
    reason_code = payload.get("reason_code")
    reason = payload.get("reason")
    explicitly_benign = payload.get("explicitly_benign")
    model = payload.get("command_model")
    if (
        not isinstance(decision, str)
        or decision not in {"allow", "deny"}
        or not isinstance(action, str)
        or action not in _COMMAND_REVIEW_ACTIONS
        or not isinstance(reason_code, str)
        or not reason_code
        or not isinstance(reason, str)
        or not reason
        or not isinstance(explicitly_benign, bool)
        or not isinstance(model, dict)
        or not _model_answers_command(model, command.strip())
    ):
        return None
    if explicitly_benign != (decision == "allow" and action == "allow"):
        return None
    if action in REVIEW_TIER_ACTIONS and decision != "deny":
        return None
    return payload


def _no_review(reason: str, detail: object = None) -> None:
    code = stable_code(detail)
    record_reason("native_review_empty", f"code={reason}" + (f" cause={code}" if code else ""))


def review_pre_tool_native(
    command: str,
    *,
    guard_home: Path,
    cwd: Path | None,
    home_dir: Path | None,
    execution_environment: Mapping[str, object] | None = None,
    timeout_seconds: float = 0.5,
    record_health: bool = True,
    extension_evidence: bool = False,
    timeout_ceiling_seconds: float = 1.0,
) -> dict[str, Any] | None:
    """Return the Rust PreToolUse decision, or None when native cannot decide.

    ``record_health=False`` is for advisory callers running on a shortened
    budget: their timeouts and overloads must not feed resident backoff.

    ``cwd`` and ``home_dir`` say where the command runs. Every rule that
    reads a path needs them to resolve ``../sibling`` and ``~/Code``, and
    refuses the command without them, so a caller that leaves them out gets a
    review for commands the enforced hook lane allows.

    ``execution_environment`` is the stamp the outer hook bridge took in the
    shell the command will run in. The rules that answer for an inherited
    variable — a ``RIPGREP_CONFIG_PATH`` that prepends options to ``rg``, an
    npm or rustup variable that moves what a tool loads — cannot be proven
    without it, because neither this process nor the resident runtime is that
    shell. A caller that cannot name the environment leaves it out and those
    rules keep their review.

    ``extension_evidence=True`` asks the resident to decide under the extension
    controls of the snapshot it admitted and to return the
    ``command_extensions`` evidence with the decision. A caller that resolves
    the review against those controls needs it, and fails closed on a reply
    that carries none.

    ``timeout_ceiling_seconds`` bounds ``timeout_seconds``. A hook keeps the
    one-second default; a diagnostic caller that enforces nothing, such as
    command inspection, may raise it to wait for a warming runtime.
    """
    status = native_runtime_status()
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or _PRETOOL_AUTHORITY_FEATURE not in status.capabilities.features
        or timeout_seconds <= 0
    ):
        return _no_review("native_review_runtime_unavailable")
    timeout_seconds = min(timeout_seconds, max(0.0, min(timeout_ceiling_seconds, 9.0)))
    deadline_started = time.monotonic()
    deadline_monotonic = deadline_started + timeout_seconds
    deadline_budget_ms = max(1, min(9_000, int(timeout_seconds * 1_000)))
    request: dict[str, Any] = {
        "command": command,
        "dialect": "posix",
        "transport": "shell_string",
        "extraction_provenance": "guard-shell",
    }
    if cwd is not None:
        request["cwd"] = str(cwd)
    if home_dir is not None:
        request["home_dir"] = str(home_dir)
    # Several rules answer for what the command inherits from the shell: a
    # RIPGREP_CONFIG_PATH that prepends options to rg, an npm or rustup
    # variable that moves what a tool loads, the HOME a tilde expands from.
    # The runtime cannot read any of it: the resident daemon is started with
    # its own sanitized environment. This process is the hook, running in the
    # agent's shell, so it is the one that can say.
    if isinstance(execution_environment, Mapping):
        request["execution_environment"] = dict(execution_environment)
    if extension_evidence:
        request["extension_evidence"] = True
    encoded = json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > _MAX_REQUEST_BYTES:
        # A shell with many exported names can outgrow the request bound. The
        # environment is the one part that only widens what may be allowed, so
        # dropping it leaves every rule that needs it unproven rather than
        # losing the decision altogether.
        request.pop("execution_environment", None)
        encoded = json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > _MAX_REQUEST_BYTES:
            return _no_review("native_review_request_too_large")
    environment = _isolated_environment()
    resident = json.dumps(
        {
            "operation": "pre_tool_use",
            "deadline_budget_ms": deadline_budget_ms,
            "request": request,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    output = native_resident_client_request(
        executable=status.identity.path,
        guard_home=guard_home,
        environment=environment,
        payload=resident,
        deadline_monotonic=deadline_monotonic,
    )
    if output is not None:
        try:
            payload = json.loads(output)
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = None
        if _native_error(payload, deadline_monotonic=deadline_monotonic) == "native_overloaded":
            if record_health:
                native_record_overload(status.identity.sha256, guard_home)
            return _no_review("native_review_overloaded")
        decoded = _decode_pre_tool(payload, command=command)
        if decoded is not None:
            if record_health:
                native_record_resident_success(status.identity.sha256, guard_home)
            return decoded
        error = payload.get("error") if isinstance(payload, dict) else None
        _no_review("native_review_reply_rejected", error)
    else:
        _no_review("native_review_no_reply", native_resident_client_failure_code())
    if record_health:
        native_record_resident_failure(
            status.identity.sha256,
            guard_home,
            reason="native_pre_tool_resident_unavailable",
        )
    return None


__all__ = ["review_pre_tool_native"]
