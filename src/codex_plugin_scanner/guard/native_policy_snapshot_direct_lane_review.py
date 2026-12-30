"""Daemon facts the resident needs to queue a reviewed ``PreToolUse`` itself.

When the daemon pauses a reviewed ``PreToolUse`` for approval it reads the
blocked-request mode from Guard config, links the approval center from its
runtime state, binds the queued request to its store's connection source, and
rebuilds the action envelope with its own working directory. A resident that
queues such a request without the daemon needs those same four facts, as the
daemon had them when it published. The resident's DirectLaneReviewFacts
checks each observation independently when admitting the binding.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Mapping

from .native_policy_snapshot_codec import _utf8_size_v3
from .native_policy_snapshot_constants import POLICY_SNAPSHOT_MAX_JSON_STRING_BYTES
from .store_approval_queries import read_hook_approval_center_origin


def _wire_text(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    size = _utf8_size_v3(value)
    return value if size is not None and size <= POLICY_SNAPSHOT_MAX_JSON_STRING_BYTES else None


def _read_origin(store: object) -> tuple[bool, str | None]:
    # The daemon falls back to the default origin until its runtime state
    # records where it listens, and when that state is unreadable. That
    # fallback is not the origin the daemon links once the state lands, so
    # neither case binds an origin; an unreadable state reports itself as
    # unknown so a transient lock reads as no change.
    try:
        origin = read_hook_approval_center_origin(store)
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        return False, None
    return True, _wire_text(origin)


def approval_center_origin(store: object) -> str | None:
    """The approval center origin the daemon links a queued review to.

    A runtime state that is unreadable or does not yet record where the daemon
    listens binds no origin, so a reviewed hook defers.
    """

    return _read_origin(store)[1]


def review_host_cwd() -> str | None:
    """The working directory the daemon rebuilds the action envelope with."""

    try:
        cwd = os.getcwd()
    except OSError:
        return None
    return _wire_text(cwd)


def recheckable_review_facts(store: object) -> tuple[str | None, str | None] | None:
    """The review facts that no watched policy input covers.

    ``None`` when the runtime state could not be read, so a transient lock
    neither reads as a moved origin nor closes the lane.
    """

    readable, origin = _read_origin(store)
    if not readable:
        return None
    return origin, review_host_cwd()


def with_review_facts(
    binding: Mapping[str, object] | None,
    *,
    store: object,
    blocked_request_mode: str | None,
) -> dict[str, object] | None:
    """Add the review facts."""

    if binding is None:
        return None
    bound = dict(binding)
    facts = {
        "blocked_request_mode": _wire_text(blocked_request_mode),
        "approval_center_origin": approval_center_origin(store),
        "review_oauth_source": _wire_text(getattr(store, "_guard_source", None)),
        "review_host_cwd": review_host_cwd(),
    }
    bound.update({name: value for name, value in facts.items() if value is not None})
    return bound
