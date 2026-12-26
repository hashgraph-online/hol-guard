"""Asking native authority for a Windows command list, and what it refused."""

from __future__ import annotations

from ..native_restricted_pytest import restricted_native
from .restricted_pytest_model import RestrictedPytestError
from .restricted_workspace import _reject

# How `restricted_native` reports a request the runtime never answered, as
# opposed to a refusal the runtime gave.
_NO_ANSWER = "Native restricted execution preparation is unavailable ("


def prepared_list(
    fields: dict[str, object], refusals: list[RestrictedPytestError] | None = None
) -> dict[str, object] | None:
    """The command list native authority reads, or `None` when it refuses one.
    `refusals` receives what it said, for a caller with no other route.

    A runtime that did not answer in time says nothing about the command, so
    ask once more and then stop, rather than hand the command to routes built
    for other receipts."""
    for attempt in range(2):
        try:
            return restricted_native("prepare_workspace_contained", fields, dict)
        except RestrictedPytestError as error:
            if not str(error).startswith(_NO_ANSWER):
                if fields.get("boxed"):
                    # It entered unproven, so no other route may run it.
                    raise
                if refusals is not None:
                    refusals.append(error)
                return None
            if attempt:
                raise _reject(
                    "Guard's runtime did not answer in time, so the command was not started. Try it again."
                ) from error
    return None


def not_started(refusals: list[RestrictedPytestError]) -> RestrictedPytestError:
    """The stop for a command the Windows runner did not take, with the last
    reason native authority gave for it."""
    message = "Guard could not prepare this command for the Windows sandbox, so it was not started."
    if not refusals:
        return _reject(message)
    stop = RestrictedPytestError(refusals[-1].reason_code, f"{message} {refusals[-1]}")
    stop.__cause__ = refusals[-1]
    return stop
