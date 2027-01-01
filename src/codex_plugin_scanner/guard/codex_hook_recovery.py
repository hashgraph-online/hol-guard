"""Authenticated inverse of an interrupted Codex manifest/config publication.

This record authorizes an exact inverse of config, manifest and the retained
authority receipt, never another install or a forward replay. Records without
a signed config identity require explicit recovery. The home-wide installer lock
must cover the record's entire lifetime. Snapshots remain private and are not
diagnostic/export material.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .codex_hook_file_integrity import CodexHookIntegrityError
from .native_hook_availability import _same_field, offline_availability
from .native_owned import require_codex_install_owner

if TYPE_CHECKING:
    from .codex_hook_repair import PendingCodexHookRepair

_PUBLICATION = offline_availability()["authority_repair"]["publication"]
_MAX_SNAPSHOT = _PUBLICATION["snapshot_bytes"]


def _publication(op: str, home: Path, **fields: Any) -> object:
    from .native_transition_files import publication

    return publication(op, home, **fields)


def _path_text(path: Path) -> str:
    return os.path.abspath(path.expanduser())


def hook_publication_pending(home: Path) -> bool:
    return _publication("pending", home) is True


def _encode(value: bytes | None) -> str | None:
    if value is None:
        return None
    if len(value) > _MAX_SNAPSHOT:
        raise _error("snapshot_too_large")
    return base64.b64encode(value).decode("ascii")


def _decode(value: object) -> bytes | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > _PUBLICATION["encoded_bytes"]:
        raise _error("snapshot_invalid")
    try:
        result = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise _error("snapshot_invalid") from exc
    if len(result) > _MAX_SNAPSHOT:
        raise _error("snapshot_too_large")
    return result


def _error(reason: str) -> CodexHookIntegrityError:
    return CodexHookIntegrityError(
        f"codex_hook_recovery_{reason}",
        "Codex publication needs recovery; Guard preserved the recovery record and current files.",
    )


def _snapshot(path: Path) -> bytes | None:
    """The private bytes of one single-link regular file, or ``None`` when absent."""
    target = _path_text(path)
    return _decode(_publication("snapshot", Path(target), path=target))


def _owned(home: Path) -> str:
    owner = require_codex_install_owner(home)
    from .runtime_transition import assert_transition_mutation_allowed

    assert_transition_mutation_allowed(home)
    return owner.operation_id


def assert_legacy_publication(
    pending: PendingCodexHookRepair, operation_id: str, repair_plan: object, fields: list[str]
) -> None:
    """Older residents need a separate journal assertion before checking the claim."""
    plan = pending.authorization.plan
    if len(pending.binding) != len(fields):
        raise _error("receipt_invalid")
    _publication(
        "assert_repair",
        plan.guard_home,
        operation_id=operation_id,
        config=_path_text(plan.config_path),
        repair_plan=repair_plan,
        publication_monotonic=pending.publication_monotonic,
        **dict(zip(fields, pending.binding, strict=True)),
    )


def _load_record(home: Path, *, live_config_conflict: bool = False) -> dict[str, object]:
    payload = _publication("load", home, live_config_conflict=live_config_conflict)
    if not isinstance(payload, dict):
        raise _error("record_invalid")
    return payload


def recover_hook_publication(home: Path) -> bool:
    """Idempotent inverse under exclusive ownership, with an all-file CAS check."""
    _owned(home)
    return _publication("recover", home) is True


def _commit_observation(
    pending: PendingCodexHookRepair, observation: dict[str, object], started_monotonic: float
) -> None:
    import time

    plan = pending.authorization.plan
    # The runtime checks the proof and durably commits before retiring the inverse.
    result = _publication(
        "commit_repair",
        plan.guard_home,
        observation=observation,
        publication=pending.publication_monotonic,
        started=started_monotonic,
        now=time.monotonic(),
        retire_committed=True,
    )
    if not _same_field(result, _PUBLICATION["commit"]):
        raise _error("invalid")
