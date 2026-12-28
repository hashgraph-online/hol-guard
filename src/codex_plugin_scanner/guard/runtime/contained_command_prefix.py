"""Peel the inert command prefixes and settings that native authority classified."""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager


@contextmanager
def _assignments_applied(assignments: Mapping[str, str]) -> Iterator[None]:
    """Export the assignments to the runner's source environment for one run.

    Each restricted profile still filters that environment, exactly as it
    filters a variable the agent's shell exported.
    """
    from .restricted_pytest_sandbox import COMMAND_SETTING_NAMES

    previous = {name: os.environ.get(name) for name in assignments}
    os.environ.update(assignments)
    names = COMMAND_SETTING_NAMES.set(COMMAND_SETTING_NAMES.get() | frozenset(assignments))
    try:
        yield
    finally:
        COMMAND_SETTING_NAMES.reset(names)
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _decode_run_prefix(reply: Mapping[str, object]) -> tuple[list[str], int | None] | None:
    core = reply.get("core")
    seconds = reply.get("seconds")
    if (
        type(core) is not list
        or not all(type(word) is str for word in core)
        or (seconds is not None and type(seconds) is not int)
    ):
        return None
    return core, seconds


def read_program_preflight(
    text: str,
) -> tuple[list[str], dict[str, str] | None, int | None, dict[str, object]]:
    """Decode the native plan. An empty recheck still requires the original receipt."""
    from ..native_restricted_pytest import restricted_native
    from .contained_test_request import _reject

    reply = restricted_native("contained_program", {"command_text": text}, dict)
    peeled = _decode_run_prefix(reply)
    if peeled is None:
        raise _reject()
    core, clock = peeled
    if reply.keys() == {"core", "recheck"}:
        pairs = reply["recheck"]
        if type(pairs) is not list or any(
            type(pair) is not list or len(pair) != 2 or not all(type(word) is str for word in pair) for pair in pairs
        ):
            raise _reject()
        return core, dict(pairs), None, {}
    if reply.keys() != {"core", "seconds", "classification"}:
        raise _reject()
    classification = reply["classification"]
    # Apply the clock before reporting a rejected classification.
    return core, None, clock, classification if type(classification) is dict else {}


def read_program_kind(command: list[str], answer: dict[str, object] | None = None, *, resolved: bool = False) -> str:
    from ..native_hook_availability import offline_availability
    from ..native_restricted_pytest import restricted_error, restricted_native
    from .contained_test_request import _reject

    classification = restricted_native("contained_resolved_program", {"command": command}, dict) if resolved else answer
    if not isinstance(classification, dict):
        raise _reject()
    failure = restricted_error(classification)
    if failure is not None:
        raise failure
    plan = offline_availability()["contained_program"]
    runner = classification.get("runner")
    allowed = plan["resolved"] if resolved else plan["order"]
    if (
        classification.keys() != {"runner"}
        or not isinstance(runner, str)
        or (runner not in allowed and runner != plan["fallback"])
    ):
        raise _reject()
    return runner
