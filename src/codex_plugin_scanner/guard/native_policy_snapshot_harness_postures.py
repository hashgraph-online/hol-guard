"""Carry per-harness posture beside, not inside, the native policy snapshot.

The Rust resident validates a strict snapshot schema and never decides
recording-only delivery; Python converts verdicts after native evaluation. So
per-harness Watch cannot be (and need not be) a snapshot field. It rides the
same publish/ACK path instead:

* the publisher captures the overrides at the ACK commit and serves them in
  its in-memory binding, and
* a verifier-key MAC'd sidecar bound to the ACKed generation and policy digest
  serves workers that read the signed snapshot file.

A missing, stale, or unauthenticated sidecar yields no overrides, so hooks fall
back to the ACKed snapshot mode. A local config edit therefore cannot weaken an
enforcing ACKed snapshot until the publisher has re-ACKed with the edit.

The sidecar also signs when each Watch reverts, so a hook bridge whose daemon
is down stops treating a harness as in Watch at the deadline the daemon would
have reverted it. A publish that changes what the sidecar signs takes a new
generation, so stopping before the sidecar is written leaves the old sidecar
bound to a generation that is no longer ACKed.
"""

from __future__ import annotations

import json
import time
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

from .native_policy_snapshot_codec import _strict_json_loads_v3
from .native_policy_snapshot_constants import _PUBLISH_TIMEOUT_SECONDS, NativePolicySnapshotError
from .native_policy_snapshot_windows_key import _reported_code
from .native_runtime import (
    _run_native_process,
    _run_native_process_result,
    native_bundled_helper_status,
    native_runtime_status,
)
from .protection_posture import VALID_PROTECTION_POSTURES
from .runtime_health.reason_codes import record_reason

HARNESS_POSTURES_BINDING_KEY = "harness_postures"
POSTURE_COMMIT_FEATURE = "native-policy-snapshot-commit-postures-v1"
POSTURE_RETIREMENT_PLAN_FEATURE = "native-policy-snapshot-plan-posture-retirement-v1"
POSTURE_RESIDENT_CONFIRMATION_FEATURE = "native-policy-snapshot-resident-confirmation-v1"
_MAX_SIDECAR_BYTES = 16 * 1024
_POSTURE_COMMIT_BUSY = "native_policy_snapshot_posture_commit_busy"


class PostureCommitBusyError(NativePolicySnapshotError):
    """The commit never reached the record (busy lock, helper not started); the same generation can still commit."""


def posture_commit_runtime(runtime_path: Path, features: Collection[str]) -> Path:
    """Resolve sidecar publication without changing the selected resident."""
    required = {POSTURE_COMMIT_FEATURE, POSTURE_RESIDENT_CONFIRMATION_FEATURE}
    if required.issubset(features):
        return runtime_path
    status = native_bundled_helper_status(deadline_monotonic=time.monotonic() + _PUBLISH_TIMEOUT_SECONDS)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or not required.issubset(status.capabilities.features)
    ):
        raise NativePolicySnapshotError("native_policy_snapshot_runtime_unavailable")
    return status.identity.path


def valid_harness_postures(value: object) -> dict[str, str]:
    """Keep only well-formed ``harness -> posture`` pairs."""

    if not isinstance(value, Mapping):
        return {}
    return {
        key: posture
        for key, posture in value.items()
        if isinstance(key, str) and key and isinstance(posture, str) and posture in VALID_PROTECTION_POSTURES
    }


WatchEnds = tuple[int | None, dict[str, int]]
"""When the machine-wide Watch and each harness Watch override revert, in epoch microseconds."""


def sidecar_generation_to_retire(guard_home: Path, *, postures: Mapping[str, str], watch_ends: WatchEnds) -> int | None:
    """Ask Rust whether the older publisher must renew before rewriting postures."""
    deadline = time.monotonic() + _PUBLISH_TIMEOUT_SECONDS
    for get_status in (native_runtime_status, native_bundled_helper_status):
        status = get_status(deadline_monotonic=deadline)
        if (
            status.available
            and status.compatible
            and status.identity is not None
            and status.capabilities is not None
            and POSTURE_RETIREMENT_PLAN_FEATURE in status.capabilities.features
        ):
            break
    else:
        raise NativePolicySnapshotError("native_policy_snapshot_runtime_unavailable")
    fields = {
        "guard_home": str(guard_home.absolute()),
        "postures": {
            "harness_postures": dict(postures),
            "harness_watch_ends_at_us": watch_ends[1],
            "watch_ends_at_us": watch_ends[0],
        },
    }
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NativePolicySnapshotError("native_policy_snapshot_deadline_exceeded")
    output = _run_native_process(
        status.identity.path,
        ("policy-snapshot-plan-posture-retirement", "--stdin"),
        input_text=json.dumps(fields, separators=(",", ":")),
        timeout_seconds=remaining,
        bounded_input_deadline=deadline,
        output_limit=_MAX_SIDECAR_BYTES,
    )
    reply = _strict_json_loads_v3(output.encode("utf-8")) if output is not None else None
    if isinstance(reply, dict) and set(reply) == {"retire_after_generation"}:
        generation = reply["retire_after_generation"]
        if generation is None or (type(generation) is int and 0 < generation < 2**64):
            return generation
    raise NativePolicySnapshotError("native_policy_snapshot_posture_retirement_invalid")


def commit_native_harness_postures(
    runtime_path: Path,
    guard_home: Path,
    *,
    generation: int,
    policy_digest: str,
    postures: dict[str, str],
    watch_ends: WatchEnds,
    resident_confirmation: dict[str, object],
) -> dict[str, str]:
    """Have Rust confirm the resident and commit the postures under one lock."""
    deadline = time.monotonic() + _PUBLISH_TIMEOUT_SECONDS
    fields: dict[str, object] = {
        "guard_home": str(guard_home.absolute()),
        "generation": generation,
        "policy_digest": policy_digest,
        "postures": {
            "harness_postures": postures,
            "harness_watch_ends_at_us": watch_ends[1],
            "watch_ends_at_us": watch_ends[0],
        },
    }
    fields["resident_confirmation"] = resident_confirmation
    result = _run_native_process_result(
        runtime_path,
        ("policy-snapshot-commit-postures", "--stdin"),
        input_text=json.dumps(fields, separators=(",", ":")),
        timeout_seconds=max(0, deadline - time.monotonic()),
        bounded_input_deadline=deadline,
        output_limit=_MAX_SIDECAR_BYTES,
    )
    if result.returncode != 0 or result.timed_out or result.output_limit_exceeded or result.containment_failed:
        # The runtime names its refusal on stderr. The publisher acts on one
        # code for every refusal here, so log the name: nothing else records
        # why Guard could not finish publishing.
        cause = "timed_out" if result.timed_out else _reported_code(result.stderr) or "no_code"
        # Nothing ran: an earlier helper of this process may still be running.
        if result.never_started:
            cause = "helper_refused"
        record_reason("native_policy_posture_commit_failed", f"cause={cause}")
        if result.never_started:
            raise PostureCommitBusyError("native_policy_snapshot_helper_refused")
        refusal = PostureCommitBusyError if cause == _POSTURE_COMMIT_BUSY else NativePolicySnapshotError
        raise refusal("native_policy_snapshot_posture_commit_failed")
    reply = _strict_json_loads_v3(result.stdout.encode("utf-8"))
    if reply == {"resident_changed": True}:
        raise NativePolicySnapshotError("native_policy_snapshot_resident_changed")
    if reply != {"harness_postures": postures}:
        raise NativePolicySnapshotError("native_policy_snapshot_posture_commit_failed")
    return postures


def settled_state_directory(
    publisher: Any, observed: object, refused: tuple[int, int] | None
) -> tuple[int, int] | None:
    """A new sample of the state folder when only the folder moved since the resident answered.

    The folder is sampled first. A resident that restarts afterwards moves it again, and the
    commit, which compares both the folder and every resident file, refuses.
    """
    directory = publisher._resident_directory_fingerprint()
    if directory not in (None, refused) and publisher._current_resident_fingerprint() == observed:
        return directory
    record_reason("native_policy_resident_replaced", f"during=commit folder_moved={directory != refused}".lower())
    return None


def binding_with_harness_postures(binding: dict[str, object], postures: Mapping[str, str]) -> dict[str, object]:
    verified = valid_harness_postures(postures)
    if verified:
        binding[HARNESS_POSTURES_BINDING_KEY] = dict(verified)
    return binding
