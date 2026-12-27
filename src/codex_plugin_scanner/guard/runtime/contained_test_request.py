"""Read a contained run's request and word its refusals.

The sink re-exports these, so callers keep importing them from
``contained_test_hook``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path

from ..desktop_core_currency import OUT_OF_SYNC_REASON, superseded_desktop_core
from .contained_authority import AUTHORITY, authority_unavailable
from .restricted_pytest import RestrictedPytestError

_FAILURE = AUTHORITY["failure"]


def _reject(response: object = None) -> RestrictedPytestError:
    # Only an unavailable *rejected receipt* may change the error wording.
    # Shape validation and unrelated later rejections must not inherit state
    # from a previous native authority call in this process.
    if authority_unavailable(response) and isinstance(response, Mapping):
        superseded = superseded_desktop_core()
        if superseded is not None:
            return RestrictedPytestError(OUT_OF_SYNC_REASON, superseded.message())
        return RestrictedPytestError(_FAILURE, AUTHORITY["unavailable"][response["reason_code"]])
    return RestrictedPytestError(_FAILURE, AUTHORITY["refusal"])


def _names_pytest(command: list[str] | None) -> bool:
    """Whether native authority reads `command` as a pytest run.

    Only the wording of a refusal turns on this, and the planners' own reading
    is what chose that wording, so the question goes back to them rather than to
    a second copy of their grammar here. The copy that stood here read `python
    -Im pytest -q` as something other than pytest, because it looked for `-m` as
    a whole word while the planners read the `m` inside the cluster.

    A command the planners never reached, or an answer native authority cannot
    give, reports the authorization that failed, exactly as an unrecognized
    command does.
    """
    if not command:
        return False
    from ..native_restricted_pytest import restricted_native

    try:
        return restricted_native("pytest_command", {"command": command}, bool) is True
    except RestrictedPytestError:
        return False


def read_contained_test_request(path: Path, expected_sha256: str, *, workspace: Path) -> dict[str, object]:
    """Read one bounded private adapter snapshot, without following its leaf.

    Native authority reads it where and as the hook wrote it, at the digest
    the rewritten command pins; any other answer refuses the run.
    """
    from ..native_restricted_pytest import restricted_native

    try:
        return restricted_native(
            "contained_test_request",
            {"path": path, "sha256": expected_sha256, "workspace": workspace},
            dict,
        )
    except RestrictedPytestError as error:
        if error.reason_code != _FAILURE and (superseded := superseded_desktop_core()) is not None:
            raise RestrictedPytestError(OUT_OF_SYNC_REASON, superseded.message()) from error
        raise _reject() from error


def _verification_failure(response: object) -> RestrictedPytestError:
    if authority_unavailable(response):
        return _reject(response)
    return RestrictedPytestError(_FAILURE, AUTHORITY["verification"])


def check_receipt(
    kind: str, plan_profile: str | None, command: list[str], response: object, *, role: str = "planned"
) -> str:
    """Ask the planner to bind a fresh receipt without forwarding approval details."""
    from ..native_restricted_pytest import restricted_native

    if not isinstance(response, Mapping):
        raise _reject()
    receipt = {key: response[key] for key in AUTHORITY["check"] if key in response}
    resume = AUTHORITY["resume"]
    if isinstance(response.get(resume), Mapping):
        receipt[resume] = {}
    if role == "capability":
        receipt.update(_hook_verdict(response))

    try:
        answer = restricted_native(
            "contained_expectation",
            {
                "kind": kind,
                "plan_profile": plan_profile,
                "command": command,
                "check": {"role": role, "receipt": receipt},
            },
            dict,
        )
    except RestrictedPytestError as error:
        raise _verification_failure(response) from error
    if not isinstance(answer, dict) or set(answer) != {"outcome"}:
        raise _verification_failure(response)
    outcome = answer["outcome"]
    if not isinstance(outcome, str) or outcome not in AUTHORITY["outcome"]:
        raise _verification_failure(response)
    return outcome


def _hook_verdict(response: Mapping[str, object]) -> dict[str, object]:
    """Return the verdict Claude Code and Codex state only inside their hook output."""
    output = response.get("hookSpecificOutput")
    if isinstance(output, Mapping) and "permissionDecision" in output:
        return {"permission_decision": output["permissionDecision"]}
    return {}


def _receipt_fields(response: Mapping[str, object]) -> dict[str, object]:
    keys = (*AUTHORITY["check"], AUTHORITY["binding"])
    return {key: response[key] for key in keys if key in response}


def _project(response: Mapping[str, object]) -> dict[str, object]:
    fields = _receipt_fields(response)
    reason = response.get("reason")
    if isinstance(reason, str):
        fields["reason_sha256"] = hashlib.sha256(reason.encode("utf-8", "surrogatepass")).hexdigest()
    return fields


def workspace_evidence(role: str, response: object, *, first: Mapping[str, object] | None = None) -> str:
    """Ask Rust about a chain or host step without forwarding private reason text."""
    from ..native_restricted_pytest import restricted_native

    if not isinstance(response, Mapping) or authority_unavailable(response):
        return "reject"
    current = _project(response)
    if role in ("host", "windows_reader"):
        current.update(_hook_verdict(response))
    request: dict[str, object] = {"role": role, "current": current}
    if first is not None:
        request["first"] = _project(first)
    try:
        answer = restricted_native("contained_expectation", {"evidence": request}, dict)
    except RestrictedPytestError as error:
        raise _verification_failure(response) from error
    if isinstance(answer, dict) and set(answer) == {"evidence"}:
        result = answer["evidence"]
        expected = AUTHORITY["evidence"]
        if isinstance(result, str) and result in expected.get(role, ()):
            return result
    raise _verification_failure(response)


def receipt_route(response: object) -> str:
    """Read the native route without sending command text or approval details."""
    from ..native_restricted_pytest import restricted_native

    if not isinstance(response, Mapping) or authority_unavailable(response):
        return "other"
    fields = _receipt_fields(response)
    try:
        answer = restricted_native("contained_expectation", {"route": fields}, dict)
    except RestrictedPytestError as error:
        raise _verification_failure(response) from error
    if isinstance(answer, dict) and set(answer) == {"route"}:
        route = answer["route"]
        if isinstance(route, str) and route in AUTHORITY["route"]:
            return route
    raise _verification_failure(response)


def carried_receipt(response: object, issued: Mapping[str, object] | None) -> object:
    if issued is not None and receipt_route(response) == "plain":
        return issued
    return response


def directory_plan(
    payload: dict[str, object], *, workspace: Path, home: Path | None
) -> tuple[Path, bool, dict[str, object], dict[str, object]]:
    """Decode both authorization forms from one native directory resolution."""
    from ..native_restricted_pytest import restricted_native

    source = payload.get("tool_input")
    if (
        not isinstance(source, dict)
        or not isinstance(source.get("cwd"), str)
        or "toolInput" in payload
        or "arguments" in payload
    ):
        raise _reject()
    answer = restricted_native(
        "contained_run_directory",
        {"cwd": source.get("cwd"), "command": source.get("command"), "workspace": workspace, "home": home},
        dict,
    )
    root, bounded, command = answer.get("root"), answer.get("bounded"), answer.get("command")
    if (
        not isinstance(root, str)
        or not Path(root).is_absolute()
        or "\x00" in root
        or not isinstance(bounded, bool)
        or not isinstance(command, str)
        or not command
        or "\x00" in command
    ):
        raise _reject()
    rest = {key: value for key, value in source.items() if key != "cwd"}
    rooted = {**payload, "cwd": root, "tool_input": rest}
    changed = {**payload, "tool_input": {**rest, "command": command}}
    return Path(root), bounded, rooted, changed


def anchored_argv(command: tuple[str, ...], directory: Path) -> list[str]:
    from ..native_restricted_pytest import restricted_native

    words: list[str] = restricted_native("contained_anchor_argv", {"command": command, "directory": directory}, list)
    if (
        len(words) != len(command)
        or not words
        or not all(isinstance(word, str) and "\x00" not in word for word in words)
    ):
        raise _reject()
    return words
