"""The native ``hook_failure`` answer a hook gets when review cannot finish."""

from __future__ import annotations

import json
from typing import Any

RUNTIME_MISSING = "HOL Guard's native runtime is missing, so Guard blocked this hook. Run `hol-guard repair`."


def outage_stderr_failure(event_name: str) -> tuple[str, str, int]:
    """The runtime's stderr table for the moment it cannot be asked.

    A deciding event is refused with exit 2. An event that only reports on
    finished work stays silent with exit 0: exit 2 on ``Stop`` would keep the
    agent from stopping.
    """

    from .hook_review.hook_fail_closed import CLI_FAILURE_DELIVERY, fail_closed_event_kind

    message, code = CLI_FAILURE_DELIVERY["stderr"][fail_closed_event_kind(event_name)]
    return "", message.replace("$reason", RUNTIME_MISSING), code


def native_hook_failure(
    harness: str,
    event_name: str,
    reason: str,
    *,
    reason_code: str | None = None,
    prompt_reason: str | None = None,
    deadline: float | None = None,
) -> tuple[str, int] | None:
    """The document and exit status the runtime gives a hook it could not review.

    ``None`` means the runtime did not answer; the caller then blocks with
    ``RUNTIME_MISSING``.
    """

    from .native_runner_authority import NativeRunnerAuthorityRefusalError, native_runner_authority

    try:
        args: dict[str, Any] = {"harness": harness, "event_name": event_name, "reason": reason}
        if reason_code is not None:
            args["reason_code"] = reason_code
        if prompt_reason is not None:
            args["prompt_reason"] = prompt_reason
        try:
            answer = native_runner_authority("hook_failure", args, deadline_monotonic=deadline)
        except NativeRunnerAuthorityRefusalError as error:
            if prompt_reason is None or str(error) != "native_runner_authority_invalid":
                return None
            # Earlier residents reject the extra field. Retry only this read-only
            # render on explicit refusal, within the original deadline.
            from .hook_review.hook_fail_closed import fail_closed_event_kind, failure_reason

            del args["prompt_reason"]
            args["reason"] = failure_reason(fail_closed_event_kind(event_name), reason, prompt_reason)
            answer = native_runner_authority("hook_failure", args, deadline_monotonic=deadline)
    except Exception:
        return None
    document, exit_code = answer.get("document"), answer.get("exit_code")
    if isinstance(document, str) and isinstance(exit_code, int) and not isinstance(exit_code, bool):
        return document, exit_code
    return None


def native_stderr_hook_failure(
    harness: str, event_name: str, reason: str, *, deadline: float | None = None
) -> tuple[str, str, int]:
    """The stdout, stderr and exit status a harness that reads refusals from stderr gets.

    A runtime that does not answer blocks a deciding event with ``RUNTIME_MISSING``
    and leaves an observing event silent.
    """

    from .native_runner_authority import native_runner_authority

    try:
        answer = native_runner_authority(
            "hook_failure",
            {"harness": harness, "event_name": event_name, "reason": reason, "stderr": True},
            deadline_monotonic=deadline,
        )
    except Exception:
        return outage_stderr_failure(event_name)
    document, stderr, exit_code = answer.get("document"), answer.get("stderr"), answer.get("exit_code")
    if (
        isinstance(document, str)
        and isinstance(stderr, str)
        and isinstance(exit_code, int)
        and not isinstance(exit_code, bool)
    ):
        return document, stderr, exit_code
    return outage_stderr_failure(event_name)


def native_hook_failure_document(
    harness: str,
    event_name: str,
    reason: str,
    *,
    reason_code: str | None = None,
    prompt_reason: str | None = None,
    deadline: float | None = None,
) -> dict[str, object] | None:
    """Decode the Rust-owned fail-closed document at the transport boundary."""

    native = native_hook_failure(
        harness,
        event_name,
        reason,
        reason_code=reason_code,
        prompt_reason=prompt_reason,
        deadline=deadline,
    )
    if native is None:
        return None
    try:
        decoded = json.loads(native[0])
    except (TypeError, ValueError):
        return None
    return dict(decoded) if isinstance(decoded, dict) else None
