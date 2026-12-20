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

from .native_policy_snapshot_codec import _strict_json_loads_v3
from .native_policy_snapshot_constants import _PUBLISH_TIMEOUT_SECONDS, NativePolicySnapshotError
from .native_runtime import _run_native_process, native_bundled_helper_status, native_runtime_status
from .protection_posture import VALID_PROTECTION_POSTURES

HARNESS_POSTURES_BINDING_KEY = "harness_postures"
POSTURE_COMMIT_FEATURE = "native-policy-snapshot-commit-postures-v1"
POSTURE_RETIREMENT_PLAN_FEATURE = "native-policy-snapshot-plan-posture-retirement-v1"
POSTURE_RESIDENT_CONFIRMATION_FEATURE = "native-policy-snapshot-resident-confirmation-v1"
_MAX_SIDECAR_BYTES = 16 * 1024


def posture_commit_runtime(runtime_path: Path, features: Collection[str]) -> tuple[Path, bool]:
    """Resolve sidecar publication without changing the selected resident."""
    if POSTURE_COMMIT_FEATURE in features:
        return runtime_path, POSTURE_RESIDENT_CONFIRMATION_FEATURE in features
    status = native_bundled_helper_status(deadline_monotonic=time.monotonic() + _PUBLISH_TIMEOUT_SECONDS)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or POSTURE_COMMIT_FEATURE not in status.capabilities.features
    ):
        raise NativePolicySnapshotError("native_policy_snapshot_runtime_unavailable")
    return status.identity.path, POSTURE_RESIDENT_CONFIRMATION_FEATURE in status.capabilities.features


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


def signed_watch_ends(postures: Mapping[str, str], deadlines: WatchEnds | None) -> WatchEnds:
    """The Watch deadlines to sign beside ``postures``.

    Only Watch overrides keep a harness deadline. Unknown deadlines (``None``)
    sign every Watch as already over, so a bridge whose daemon is down never
    continues a call on a Watch whose end it cannot prove is still ahead.
    """

    watched = sorted(harness for harness, posture in valid_harness_postures(postures).items() if posture == "watch")
    if deadlines is None:
        return 0, dict.fromkeys(watched, 0)
    posture_at, harness_at = deadlines
    return posture_at, {harness: harness_at[harness] for harness in watched if harness in harness_at}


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
    resident_confirmation: dict[str, object] | None = None,
) -> dict[str, str]:
    """Commit the postures after the publisher has rechecked its ACK."""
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
    if resident_confirmation is not None:
        fields["resident_confirmation"] = resident_confirmation
    output = _run_native_process(
        runtime_path,
        ("policy-snapshot-commit-postures", "--stdin"),
        input_text=json.dumps(fields, separators=(",", ":")),
        timeout_seconds=max(0, deadline - time.monotonic()),
        bounded_input_deadline=deadline,
        output_limit=_MAX_SIDECAR_BYTES,
    )
    reply = _strict_json_loads_v3(output.encode("utf-8")) if output is not None else None
    if reply == {"resident_changed": True}:
        raise NativePolicySnapshotError("native_policy_snapshot_resident_changed")
    if reply != {"harness_postures": postures}:
        raise NativePolicySnapshotError("native_policy_snapshot_posture_commit_failed")
    return postures


def binding_with_harness_postures(binding: dict[str, object], postures: Mapping[str, str]) -> dict[str, object]:
    verified = valid_harness_postures(postures)
    if verified:
        binding[HARNESS_POSTURES_BINDING_KEY] = dict(verified)
    return binding
