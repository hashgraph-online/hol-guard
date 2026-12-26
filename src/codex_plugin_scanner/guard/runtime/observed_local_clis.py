"""Backfill unlisted CLI suggestions from commands Guard already paused.

Detection normally happens at hook time. Commands paused before a release that
could identify them (for example ``npx wrangler``) would otherwise only appear
after the next run, so the Extensions refresh replays recent paused commands
through the same identity rules. Replay never executes anything, never grants
authority and never bumps the observed count of a CLI that is already listed.
Each replayed CLI keeps the time of its paused request, so it can age out.
A replayed CLI keeps the file its command launched, as the hook records it, so
Load commands can read its help without asking the operator where it is.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from ..native_local_cli_identity import track_local_cli_identity_failures
from ..native_runtime import native_runtime_status
from ..store_local_cli_retention import later_timestamp
from .custom_extension_suggestion import observation_path_class
from .local_cli_identity import identify_unlisted_cli_identities
from .time_support import parse_utc_timestamp

if TYPE_CHECKING:
    from ..store import GuardStore

_LOGGER = logging.getLogger(__name__)
MAX_OBSERVED_CLI_REQUESTS = 500
MAX_OBSERVED_CLI_COMMANDS = 100
_MAX_COMMAND_CHARS = 4096
_HISTORY_FEATURE = "guard-store-local-cli-history-replay-v1"
_HISTORY_METHOD = "local_cli_history_replay_plan"


def commands_from_requests(records: Sequence[Mapping[str, object]]) -> tuple[tuple[str, Path], ...]:
    """Return unique ``(command, workspace)`` pairs from paused shell requests."""

    seen: dict[tuple[str, str], None] = {}
    for record in records[:MAX_OBSERVED_CLI_REQUESTS]:
        command = record.get("raw_command_text")
        workspace = record.get("workspace")
        if not isinstance(command, str) or not isinstance(workspace, str):
            continue
        command = command.strip()
        if not command or len(command) > _MAX_COMMAND_CHARS or command.startswith("tool:"):
            continue
        seen.setdefault((command, workspace), None)
        if len(seen) >= MAX_OBSERVED_CLI_COMMANDS:
            break
    return tuple((command, Path(workspace)) for command, workspace in seen)


def _legacy_replay_commands(store: GuardStore, *, include_times: bool) -> tuple[tuple[str, Path, str | None], ...]:
    records = store.list_approval_requests(status=None, limit=MAX_OBSERVED_CLI_REQUESTS)
    latest = _latest_request_times(records) if include_times else {}
    return tuple(
        (command, workspace, latest.get((command, str(workspace))))
        for command, workspace in commands_from_requests(records)
    )


def _replay_commands(store: GuardStore, *, include_times: bool) -> tuple[tuple[str, Path, str | None], ...]:
    """One bounded snapshot on capable runtimes; the exact old read otherwise."""

    call = getattr(store, "_native_store_call", None)
    if not callable(call):
        return _legacy_replay_commands(store, include_times=include_times)
    status = native_runtime_status()
    if (
        not status.available
        or not status.compatible
        or status.capabilities is None
        or _HISTORY_FEATURE not in status.capabilities.features
    ):
        return _legacy_replay_commands(store, include_times=include_times)
    # An advertised method that fails is an unavailable answer, not a
    # reason to silently switch peers. Only a preflight absence or an
    # explicit compatibility result uses the old read.
    reply = call(_HISTORY_METHOD, {"include_times": include_times})

    invalid = "native_local_cli_history_replay_invalid"
    if (
        not isinstance(reply, dict)
        or set(reply) != {"compatibility_required", "commands"}
        or type(reply["compatibility_required"]) is not bool
        or not isinstance(reply["commands"], list)
        or len(reply["commands"]) > MAX_OBSERVED_CLI_COMMANDS
    ):
        raise sqlite3.DatabaseError(invalid)
    if reply["compatibility_required"]:
        if reply["commands"]:
            raise sqlite3.DatabaseError(invalid)
        return _legacy_replay_commands(store, include_times=include_times)
    planned: list[tuple[str, Path, str | None]] = []
    seen: set[tuple[str, str]] = set()
    for item in reply["commands"]:
        if not isinstance(item, list) or len(item) != 3:
            raise sqlite3.DatabaseError(invalid)
        command, raw_workspace, stamp = item
        if (
            not isinstance(command, str)
            or command != command.strip()
            or not command
            or len(command) > _MAX_COMMAND_CHARS
            or command.startswith("tool:")
            or not isinstance(raw_workspace, str)
            or (
                stamp is not None
                and (not include_times or not isinstance(stamp, str) or parse_utc_timestamp(stamp) is None)
            )
            or (command, raw_workspace) in seen
        ):
            raise sqlite3.DatabaseError(invalid)
        workspace = Path(raw_workspace)
        if str(workspace) != raw_workspace:
            # The two path implementations need not agree on every platform.
            # This read-only answer cannot safely replace the legacy index.
            return _legacy_replay_commands(store, include_times=include_times)
        seen.add((command, raw_workspace))
        planned.append((command, workspace, stamp))
    return tuple(planned)


def discover_observed_local_clis(store: GuardStore, *, seen_at: str, home_dir: Path | None) -> int:
    """Record CLIs from paused commands that are not listed yet; return how many were added."""

    known = {item.get("cli_id") for item in store.list_local_cli_items()}
    added = 0
    for command, workspace, observed_at in _replay_commands(store, include_times=True):
        if not workspace.is_dir():
            continue
        with track_local_cli_identity_failures() as failures:
            identities = identify_unlisted_cli_identities(command, cwd=workspace, home_dir=home_dir)
        if failures:
            continue
        for identity in identities:
            if identity.cli_id in known:
                continue
            # The store skips history older than retention or than a Forget.
            store.record_local_cli_observation(
                identity,
                seen_at=observed_at if observed_at is not None else seen_at,
                source_path=identity.path_class
                or launched_file(identity.source_path)
                or observation_path_class(identity.source_path),
                surface="cli",
                only_if_missing=True,
                replayed_at=seen_at,
            )
            known.add(identity.cli_id)
            added += 1
    return added


def launched_file(source_path: str | None) -> str | None:
    """The resolved file a command launched, as ``local_cli_hook_op::launched_file`` keeps it."""

    return source_path if source_path and Path(source_path).is_absolute() else None


def paused_launch_paths(store: GuardStore, item: Mapping[str, object], *, home_dir: Path | None) -> Iterator[str]:
    """Files Guard's paused commands launched as ``item``, newest first.

    A tool listed before the hook kept the launched file has only a path class,
    but the command Guard paused still names the file. Only commands that
    mention the tool's name are identified, and nothing runs.
    """

    cli_id, name = item.get("cli_id"), item.get("name")
    if not isinstance(cli_id, str) or not isinstance(name, str) or not name:
        return
    for command, workspace, _ in _replay_commands(store, include_times=False):
        if name not in command or not workspace.is_dir():
            continue
        with track_local_cli_identity_failures() as failures:
            identities = identify_unlisted_cli_identities(command, cwd=workspace, home_dir=home_dir)
        if failures:
            continue
        for identity in identities:
            found = launched_file(identity.source_path)
            if identity.cli_id == cli_id and found is not None:
                yield found


def _latest_request_times(records: Sequence[Mapping[str, object]]) -> dict[tuple[str, str], str]:
    latest: dict[tuple[str, str], str] = {}
    for record in records[:MAX_OBSERVED_CLI_REQUESTS]:
        command, workspace = record.get("raw_command_text"), record.get("workspace")
        # A retried request refreshes last_seen_at, not created_at.
        stamp = record.get("last_seen_at") or record.get("created_at")
        if not all(isinstance(value, str) for value in (command, workspace, stamp)):
            continue
        if parse_utc_timestamp(stamp) is None:
            continue
        key = (str(command).strip(), str(Path(str(workspace))))
        latest[key] = later_timestamp(latest.get(key), str(stamp))
    return latest


def backfill_observed_local_clis(store: GuardStore, *, seen_at: str, home_dir: Path | None) -> None:
    """Best-effort backfill; a failure leaves the listing as it was."""

    try:
        discover_observed_local_clis(store, seen_at=seen_at, home_dir=home_dir)
    except (OSError, RuntimeError, TypeError, ValueError, KeyError, UnicodeError, sqlite3.Error):
        _LOGGER.warning("observed CLI backfill failed", exc_info=True)


__all__ = [
    "backfill_observed_local_clis",
    "commands_from_requests",
    "discover_observed_local_clis",
    "launched_file",
    "paused_launch_paths",
]
