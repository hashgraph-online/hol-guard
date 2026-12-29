"""Ask the local daemon to inspect one command, never turning an outage into a verdict.

This module only orchestrates the daemon round trip for ``hol-guard command
test`` and ``command explain``. The daemon's native runtime owns the verdict.
When it cannot answer, the result is a typed ``native_unavailable`` payload
whose ``readiness`` block names why; it is never ``no_match``.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from ..native_daemon_client import GuardDaemonRequestError
from ..runtime.command_inspection import (
    MAX_INSPECTION_COMMAND_BYTES,
    exceeds_inspection_limit,
    inspection_readiness,
    recovery_commands,
    unavailable_command_inspection,
)
from .inspection_presentation_wire import InspectionPresentation, strip_display_fields

# A freshly started runtime may need a moment before its first native answer.
# Inspection has no side effects, so an unavailable answer is asked again
# until this budget runs out; the last unavailable answer is then reported.
WARMUP_BUDGET_SECONDS = 5.0
WARMUP_POLL_SECONDS = 0.5


def _inspection_failure_code(error: GuardDaemonRequestError) -> str | None:
    if error.status == 502 and error.code in {"inspection_terminal_rejected", "inspection_result_unavailable"}:
        return error.code
    if error.status is None and error.code == "inspection_result_unavailable":
        return error.code
    return None


def _raise_inspection_validation_error(error: GuardDaemonRequestError) -> None:
    # These exact response codes describe invalid input, not a cold daemon.
    # Preserve the direct client's status/code and do not rerun the command
    # simply to repair a request that cannot be accepted.
    if error.status != 400:
        return
    messages = {
        "invalid_cwd": "Inspection requires an absolute working directory (invalid_cwd).",
        "invalid_home_dir": "Inspection requires an absolute home directory (invalid_home_dir).",
        "invalid_inspection_command": "Inspection command is invalid (invalid_inspection_command).",
    }
    if error.code is not None and (message := messages.get(error.code)) is not None:
        raise ValueError(message) from error


class InspectionClient(Protocol):
    def inspect_command(self, payload: dict[str, object], *, timeout: float | None = None) -> dict[str, object]: ...


def _still_warming(payload: dict[str, object]) -> bool:
    if payload.get("status") != "native_unavailable":
        return False
    readiness = payload.get("readiness")
    # A failed native evaluation is a terminal block, not a cold runtime.
    return not (isinstance(readiness, dict) and readiness.get("state") == "failed")


def _with_readiness(payload: dict[str, object], reason_code: str, guard_home: Path) -> dict[str, object]:
    if payload.get("status") != "native_unavailable":
        return payload
    readiness = payload.get("readiness")
    if not isinstance(readiness, dict):
        payload["readiness"] = inspection_readiness(reason_code, guard_home=guard_home)
        return payload
    # The daemon cannot know which home this CLI selected; name it so a copied
    # recovery command repairs the installation that failed.
    readiness["recovery_commands"] = recovery_commands(guard_home)
    return payload


def inspect_through_daemon(
    command_text: str,
    *,
    guard_home: Path,
    workspace: Path,
    home: Path,
    client_for: Callable[[Path], InspectionClient],
    ensure_daemon: Callable[..., object],
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    presentation: InspectionPresentation | None = None,
) -> dict[str, object]:
    """Return the daemon's inspection, or a typed unavailable result.

    A command longer than the engine reads raises ``ValueError``: the daemon
    would refuse it, and repairing the daemon would not help.
    """

    if exceeds_inspection_limit(command_text):
        raise ValueError(f"Command text is longer than the {MAX_INSPECTION_COMMAND_BYTES:,} bytes Guard can inspect")
    request: dict[str, object] = {"command": command_text, "cwd": str(workspace), "home_dir": str(home)}

    def ask(timeout: float | None = None) -> dict[str, object]:
        client = client_for(guard_home)
        sent = request
        if presentation is not None:
            # Endpoint resolution and authentication precede the request's
            # display budget; neither changes the existing request timeout.
            sent = presentation.inspect_offer(request, timeout if timeout is not None else 5.0)
        payload = client.inspect_command(sent) if timeout is None else client.inspect_command(sent, timeout=timeout)
        if presentation is not None:
            presentation.take(payload)
        else:
            strip_display_fields(payload)
        return payload

    def unavailable(code: str) -> dict[str, object]:
        if presentation is not None:
            presentation.clear()
        payload = unavailable_command_inspection(command_text, cwd=workspace, home_dir=home, reason_code=code)
        return _with_readiness(payload, code, guard_home)

    try:
        payload = ask()
    except GuardDaemonRequestError as error:
        _raise_inspection_validation_error(error)
        # A completed or possibly delivered inspection cannot be replayed
        # merely to recover presentation.
        if (code := _inspection_failure_code(error)) is not None:
            return unavailable(code)
        try:
            ensure_daemon(guard_home, home_dir=home)
        except TimeoutError:
            return unavailable("daemon_start_timeout")
        except (RuntimeError, OSError):
            return unavailable("daemon_start_failed")
        try:
            payload = ask()
        except GuardDaemonRequestError as error:
            _raise_inspection_validation_error(error)
            if (code := _inspection_failure_code(error)) is not None:
                return unavailable(code)
            return unavailable("daemon_request_failed")
    deadline = clock() + WARMUP_BUDGET_SECONDS
    while _still_warming(payload) and clock() + WARMUP_POLL_SECONDS < deadline:
        sleep(WARMUP_POLL_SECONDS)
        remaining = deadline - clock()
        if remaining <= 0:
            break
        try:
            # Each retry gets only what is left of the budget, so a slow
            # answer cannot keep the CLI waiting past it.
            payload = ask(remaining)
        except GuardDaemonRequestError as error:
            _raise_inspection_validation_error(error)
            if (code := _inspection_failure_code(error)) is not None:
                return unavailable(code)
            return unavailable("daemon_request_failed")
    return _with_readiness(payload, "native_review_unavailable", guard_home)


def inspect_for_output(
    command_text: str,
    *,
    mode: str,
    as_json: bool,
    guard_home: Path,
    workspace: Path,
    home: Path,
    client_for: Callable[[Path], InspectionClient],
    ensure_daemon: Callable[..., object],
) -> tuple[dict[str, object], InspectionPresentation | None]:
    presentation = None if as_json else InspectionPresentation(mode)
    if presentation is None:
        payload = inspect_through_daemon(
            command_text,
            guard_home=guard_home,
            workspace=workspace,
            home=home,
            client_for=client_for,
            ensure_daemon=ensure_daemon,
        )
    else:
        payload = inspect_through_daemon(
            command_text,
            guard_home=guard_home,
            workspace=workspace,
            home=home,
            client_for=client_for,
            ensure_daemon=ensure_daemon,
            presentation=presentation,
        )
    return payload, presentation


def complete_inspection_output(
    payload: dict[str, object],
    mode: str,
    command_text: str,
    presentation: InspectionPresentation | None,
) -> None:
    payload["mode"] = mode
    if mode == "explain" and payload.get("status") != "native_unavailable":
        if presentation is None:
            payload["effect_reach"] = effect_reach(command_text)
        else:
            payload["effect_reach"] = effect_reach(
                command_text,
                presentation=presentation,
                inspection_payload=payload,
            )


def effect_reach(
    command_text: str,
    *,
    presentation: InspectionPresentation | None = None,
    inspection_payload: dict[str, object] | None = None,
) -> dict[str, object]:
    """The effect classes the native runtime says a command can reach in enforced mode.

    A label for ``command explain`` only; it never feeds a decision. An answer
    the runtime does not give is reported as unavailable, never as "none".
    """
    from ..extension_builder.errors import BuilderError
    from .extension_builder_cloud import native_pack_request

    request: dict[str, object] = {"op": "reach", "command": command_text}
    if presentation is not None:
        presentation.clear()
        if inspection_payload is not None:
            request = presentation.reach_offer(request, inspection_payload, 30.0)
    try:
        reply = (
            native_pack_request(request, code="effect_reach", presentation=presentation)
            if presentation is not None
            else native_pack_request(request, code="effect_reach")
        )
    except (BuilderError, OSError):
        return {"status": "unavailable"}
    strip_display_fields(reply)
    classes = reply.get("classes")
    programs = reply.get("programs")
    if reply.get("ok") is not True or not isinstance(classes, list) or not isinstance(programs, list):
        if presentation is not None:
            presentation.clear()
        return {"status": "unavailable"}
    return {
        "status": "ok",
        "mode": reply.get("mode"),
        "classes": classes,
        "programs": programs,
        "per_request": reply.get("per_request") is True,
    }
