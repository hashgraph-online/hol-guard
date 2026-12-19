"""Bind hook workers to the resident-accepted native policy snapshot."""

from __future__ import annotations

import logging
import time
from pathlib import Path

from .library_call_deadline import LIBRARY_CALL_DEADLINE
from .native_policy_snapshot_codec import (
    _canonical_json_bytes_v3,
    _strict_json_loads_v3,
    derive_native_policy_verifier_key,
)
from .native_policy_snapshot_constants import (
    _PUBLISH_TIMEOUT_SECONDS,
    _RUST_SNAPSHOT_STATE_NAME,
    NATIVE_RUNTIME_STATE_DIRECTORY,
    POLICY_SNAPSHOT_AUTHORITY_MAX_BYTES,
    NativePolicySnapshotError,
)
from .native_policy_snapshot_harness_postures import (
    binding_with_harness_postures,
    read_harness_postures_sidecar,
)
from .native_policy_snapshot_storage import _read_v3_snapshot_file
from .native_runtime import _run_native_process, native_runtime_status

logger = logging.getLogger(__name__)
_ACKED_BINDING_FEATURE = "native-policy-snapshot-acked-binding-v1"


def acked_snapshot_binding_for_store(store: object) -> dict[str, object] | None:
    """Return the compact hook binding from a still-valid rust-accepted snapshot.

    Publisher cache is written before resident IPC. Bind only the nested
    snapshot inside ``policy-snapshot-v3.json`` after MAC verification.
    """

    guard_home = getattr(store, "guard_home", None)
    material_getter = getattr(store, "_policy_integrity_secret_material", None)
    if guard_home is None or not callable(material_getter):
        return None
    try:
        material = material_getter(create=False)
    except Exception:
        logger.debug("Native policy integrity material is unavailable", exc_info=True)
        return None
    if not isinstance(material, tuple) or len(material) != 2 or not isinstance(material[0], bytes):
        return None
    try:
        verifier_key = derive_native_policy_verifier_key(material[0])
        return _read_acked_binding(store, Path(guard_home), verifier_key)
    except (NativePolicySnapshotError, OverflowError):
        return None


def _read_acked_binding(store: object, guard_home: Path, verifier_key: bytes) -> dict[str, object] | None:
    deadline = time.monotonic() + _PUBLISH_TIMEOUT_SECONDS
    caller_deadline = LIBRARY_CALL_DEADLINE.get()
    if caller_deadline is not None:
        deadline = min(deadline, caller_deadline)
    status = native_runtime_status(deadline_monotonic=deadline)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or _ACKED_BINDING_FEATURE not in status.capabilities.features
    ):
        return _read_legacy_acked_binding(store, guard_home, verifier_key)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    output = _run_native_process(
        status.identity.path,
        ("policy-snapshot-acked-binding", "--stdin"),
        input_text=_canonical_json_bytes_v3(
            {"guard_home": str(guard_home.absolute()), "verifier_key": list(verifier_key)}
        ).decode("utf-8"),
        timeout_seconds=remaining,
        bounded_input_deadline=deadline,
    )
    if output is None:
        return None
    binding = _strict_json_loads_v3(output.encode("utf-8"))
    return binding if isinstance(binding, dict) else None


def _read_legacy_acked_binding(store: object, guard_home: Path, verifier_key: bytes) -> dict[str, object] | None:
    cached = _read_v3_snapshot_file(
        guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / _RUST_SNAPSHOT_STATE_NAME,
        verifier_key=verifier_key,
        maximum_bytes=POLICY_SNAPSHOT_AUTHORITY_MAX_BYTES,
    )
    if cached is None:
        return None
    snapshot, _payload = cached
    generation = snapshot.get("generation")
    expires_at_ms = snapshot.get("expires_at_ms")
    digest = snapshot.get("policy_digest")
    identity = snapshot.get("runtime_identity")
    mode = snapshot.get("mode")
    if isinstance(generation, bool) or not isinstance(generation, int) or generation <= 0:
        return None
    if not isinstance(expires_at_ms, int) or expires_at_ms <= int(time.time() * 1_000):
        return None
    if not isinstance(digest, str) or not isinstance(identity, str) or not isinstance(mode, str):
        return None
    binding: dict[str, object] = {
        "generation": generation,
        "policy_digest": digest,
        "runtime_identity": identity,
        "mode": mode,
    }
    if "command_extensions" in snapshot:
        binding["command_extensions_bound"] = True
    return binding_with_harness_postures(
        binding, read_harness_postures_sidecar(store, generation=generation, policy_digest=digest)
    )
