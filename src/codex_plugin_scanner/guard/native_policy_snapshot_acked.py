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
    NativePolicySnapshotError,
)
from .native_runtime import _run_native_process, native_bundled_helper_status, native_runtime_status
from .store_policy_integrity_key_mint import _vault_backed

logger = logging.getLogger(__name__)
_ACKED_BINDING_FEATURE = "native-policy-snapshot-acked-binding-v1"
_VAULT_ACKED_BINDING_FEATURE = "native-policy-snapshot-acked-binding-vault-v1"


def acked_snapshot_binding_for_store(store: object) -> dict[str, object] | None:
    """Return the compact hook binding from a still-valid rust-accepted snapshot.

    Publisher cache is written before resident IPC. Bind only the nested
    snapshot inside ``policy-snapshot-v3.json`` after MAC verification.
    """

    guard_home = getattr(store, "guard_home", None)
    if guard_home is None:
        return None
    try:
        return _read_acked_binding(store, Path(guard_home))
    except (NativePolicySnapshotError, OverflowError):
        return None


def _store_verifier_key(store: object) -> bytes | None:
    material_getter = getattr(store, "_policy_integrity_secret_material", None)
    if not callable(material_getter):
        return None
    try:
        material = material_getter(create=False)
    except Exception:
        logger.debug("Native policy integrity material is unavailable", exc_info=True)
        return None
    if not isinstance(material, tuple) or len(material) != 2 or not isinstance(material[0], bytes):
        return None
    return derive_native_policy_verifier_key(material[0])


def _binding_deadline() -> float:
    deadline = time.monotonic() + _PUBLISH_TIMEOUT_SECONDS
    caller_deadline = LIBRARY_CALL_DEADLINE.get()
    return deadline if caller_deadline is None else min(deadline, caller_deadline)


def _mirrored_vault(guard_home: Path, secret_store: object) -> bool:
    from .store_base import EncryptedFileSecretStore
    from .store_policy_integrity_backend import MirroredPolicyIntegritySecretStore

    return (
        type(secret_store) is MirroredPolicyIntegritySecretStore
        and secret_store._guard_home == guard_home
        and type(secret_store.fallback) is EncryptedFileSecretStore
        and secret_store.fallback.base_dir == guard_home / "secrets"
    )


def _read_acked_binding(store: object, guard_home: Path) -> dict[str, object] | None:
    deadline = _binding_deadline()
    status = native_runtime_status(deadline_monotonic=deadline)
    identity = status.identity if status.available and status.compatible else None
    features = status.capabilities.features if status.capabilities is not None else ()
    if identity is None or _ACKED_BINDING_FEATURE not in features:
        # Older selected runtimes can leave an ACK that the installed Rust
        # helper understands. This does not change resident selection.
        status = native_bundled_helper_status(deadline_monotonic=deadline)
        identity = status.identity if status.available and status.compatible else None
        features = status.capabilities.features if status.capabilities is not None else ()
    if identity is None or _ACKED_BINDING_FEATURE not in features:
        return None
    home_payload = {"guard_home": str(guard_home.absolute())}
    if _VAULT_ACKED_BINDING_FEATURE in features:
        secret_store = getattr(store, "_policy_integrity_secret_store", None)
        mirrored = _mirrored_vault(guard_home, secret_store)
        if mirrored or _vault_backed(guard_home, secret_store):
            vault_payload: dict[str, object] = dict(home_payload)
            if mirrored:
                vault_payload["require_vault_preference"] = True
            result = _native_binding_response(
                identity.path, "policy-snapshot-acked-binding-vault", vault_payload, deadline
            )
            if (
                not isinstance(result, dict)
                or set(result) != {"key_unavailable"}
                or result["key_unavailable"] is not True
            ):
                binding = result["binding"] if isinstance(result, dict) and set(result) == {"binding"} else None
                return binding if isinstance(binding, dict) else None
            # The configured store still owns reads from a primary keyring,
            # legacy Credential Manager, or older vault format.
    verifier_key = _store_verifier_key(store)
    if verifier_key is None:
        return None
    result = _native_binding_response(
        identity.path,
        "policy-snapshot-acked-binding",
        {**home_payload, "verifier_key": list(verifier_key)},
        deadline,
    )
    return result if isinstance(result, dict) else None


def _native_binding_response(path: Path, command: str, payload: dict[str, object], deadline: float) -> object:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    output = _run_native_process(
        path,
        (command, "--stdin"),
        input_text=_canonical_json_bytes_v3(payload).decode("utf-8"),
        timeout_seconds=remaining,
        bounded_input_deadline=deadline,
    )
    return _strict_json_loads_v3(output.encode("utf-8")) if output is not None else None
