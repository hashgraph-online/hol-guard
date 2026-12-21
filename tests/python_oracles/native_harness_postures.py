"""Fixture encoder for sidecars written by earlier publishers."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from pathlib import Path

from codex_plugin_scanner.guard.native_policy_snapshot_codec import derive_native_policy_verifier_key
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_harness_postures import (
    WatchEnds,
    valid_harness_postures,
)
from codex_plugin_scanner.guard.native_policy_snapshot_windows_support import _runtime_state_directory
from codex_plugin_scanner.guard.store import GuardStore


def signed_watch_ends(postures: Mapping[str, str], deadlines: WatchEnds | None) -> WatchEnds:
    """Reproduce the earlier publisher's sidecar for compatibility fixtures."""
    watched = sorted(name for name, posture in valid_harness_postures(postures).items() if posture == "watch")
    if deadlines is None:
        return 0, dict.fromkeys(watched, 0)
    machine, ends = deadlines
    return machine, {name: ends[name] for name in watched if name in ends}


def _write_private_file(path: Path, payload: bytes) -> None:
    with open(path, "wb", opener=lambda name, flags: os.open(name, flags, 0o600)) as destination:
        destination.write(payload)


def write_harness_postures_sidecar(
    store: GuardStore,
    *,
    generation: int,
    policy_digest: str,
    postures: Mapping[str, str],
    watch_ends: WatchEnds | None = None,
) -> dict[str, str]:
    path = _runtime_state_directory(store.guard_home) / "harness-postures-v1.json"
    verified = valid_harness_postures(postures)
    watch_end, harness_ends = signed_watch_ends(verified, watch_ends)
    fields = {
        "generation": generation,
        "policy_digest": policy_digest,
        "harness_postures": verified,
        "harness_watch_ends_at_us": harness_ends,
        "watch_ends_at_us": watch_end,
    }
    try:
        master_key, _ = store._policy_integrity_secret_material(create=False)
        assert master_key is not None
        key = derive_native_policy_verifier_key(master_key)
        body = json.dumps(fields, separators=(",", ":"), sort_keys=True).encode("utf-8")
        mac = hmac.new(key, b"hol-guard/harness-postures/v2\0" + body, hashlib.sha256).hexdigest()
        document = {"schema": "guard-harness-postures.v2", **fields, "mac": mac}
        _write_private_file(path, json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    except (OSError, TypeError, NativePolicySnapshotError):
        path.unlink(missing_ok=True)
        return {}
    return verified
