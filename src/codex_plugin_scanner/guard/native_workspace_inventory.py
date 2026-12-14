"""Resident bridge for the ``workspace_inventory`` op.

The resident discovers the workspace manifests and lockfiles, parses their
dependencies, merges SBOM components, summarizes manifest diffs and reports
lockfile parse warnings. This module only transports one request and strictly
validates the reply. A missing, mismatched or malformed answer raises
:class:`NativeWorkspaceInventoryError`; there is no Python fallback.
"""

from __future__ import annotations

import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .native_context import _resolve_digest_home
from .native_package_approval_hash import _transport
from .native_runtime import native_runtime_status
from .runtime.package_intent_common import PackageIntentTarget

_INVENTORY_FEATURE = "workspace-inventory-v1"
_AUDIT_TARGET_CHUNK_FEATURE = "workspace-inventory-audit-chunk-v2"
_PAYLOAD_KEYS = frozenset(
    {
        "manifest_paths",
        "lockfile_paths",
        "sbom_paths",
        "inventory",
        "inventory_digest",
        "next_offset",
        "diff",
        "lockfile_warnings",
        "scan_targets",
        "package_target",
    }
)
_TARGET_OPTIONAL_STRINGS = (
    "package_name",
    "requested_specifier",
    "source_url",
    "source_kind",
    "source_repository",
    "source_revision_kind",
    "source_identity",
    "source_invalid_reason",
    "alias",
    "dependency_group",
)
_TARGET_KEYS = frozenset({"ecosystem", "raw_spec", "extras", "editable", *_TARGET_OPTIONAL_STRINGS})
_MAX_PAGES = 1024
_ITEM_KEYS = ("ecosystem", "namespace", "name", "direct", "range", "version")
_WARNING_KEYS = frozenset({"code", "message", "path"})
_DIFF_KEYS = frozenset({"changed_package_count", "changed_paths"})


class NativeWorkspaceInventoryError(RuntimeError):
    """No authoritative native workspace inventory was available."""


class AuditDeadlineError(NativeWorkspaceInventoryError):
    """The audit's stage deadline passed before its next resident request."""


_AUDIT_DEADLINE: ContextVar[float | None] = ContextVar("guard_audit_deadline", default=None)


@contextmanager
def audit_deadline(seconds: float) -> Iterator[None]:
    """Refuse the audit's next resident request once ``seconds`` have passed.

    Each request is bounded on its own, but a large workspace can need many
    of them. A background assessment uses this to end its audit stage inside
    its lease rather than relying on the lease to expire.
    """

    token = _AUDIT_DEADLINE.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _AUDIT_DEADLINE.reset(token)


def check_audit_deadline() -> None:
    deadline = _AUDIT_DEADLINE.get()
    if deadline is not None and time.monotonic() >= deadline:
        raise AuditDeadlineError("Workspace audit passed its stage deadline")


@contextmanager
def audit_transport_deadline() -> Iterator[float | None]:
    """Bind one resident request to the stage and classify any elapsed deadline."""
    check_audit_deadline()
    try:
        yield _AUDIT_DEADLINE.get()
    finally:
        check_audit_deadline()


@dataclass(frozen=True)
class WorkspaceInventory:
    manifest_paths: tuple[str, ...]
    lockfile_paths: tuple[str, ...]
    sbom_paths: tuple[str, ...]
    inventory: tuple[dict[str, object], ...]
    diff: dict[str, object] | None
    lockfile_warnings: tuple[dict[str, object], ...]
    scan_targets: tuple[PackageIntentTarget, ...]
    package_target: PackageIntentTarget | None
    inventory_digest: str
    audit_target_chunks: tuple[tuple[PackageIntentTarget, ...], ...] | None = None


def _invalid() -> NativeWorkspaceInventoryError:
    return NativeWorkspaceInventoryError("Native workspace_inventory payload invalid")


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _invalid()
    return tuple(value)


def _item(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != set(_ITEM_KEYS):
        raise _invalid()
    if not all(isinstance(value[key], str) for key in ("ecosystem", "name")):
        raise _invalid()
    if not isinstance(value["direct"], bool):
        raise _invalid()
    if not all(value[key] is None or isinstance(value[key], str) for key in ("namespace", "range", "version")):
        raise _invalid()
    return {key: value[key] for key in _ITEM_KEYS}


def _warning(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != _WARNING_KEYS:
        raise _invalid()
    if not all(isinstance(value[key], str) for key in _WARNING_KEYS):
        raise _invalid()
    return {key: value[key] for key in ("code", "message", "path")}


def _diff(value: object) -> dict[str, object] | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != _DIFF_KEYS:
        raise _invalid()
    count = value["changed_package_count"]
    if not isinstance(count, int) or isinstance(count, bool):
        raise _invalid()
    return {"changed_package_count": count, "changed_paths": list(_strings(value["changed_paths"]))}


def _target(value: object) -> PackageIntentTarget:
    if not isinstance(value, dict) or set(value) != _TARGET_KEYS:
        raise _invalid()
    extras = value["extras"]
    if not isinstance(value["ecosystem"], str) or not isinstance(value["raw_spec"], str):
        raise _invalid()
    if not isinstance(value["editable"], bool) or not isinstance(extras, list):
        raise _invalid()
    if not all(isinstance(extra, str) for extra in extras):
        raise _invalid()
    if not all(value[key] is None or isinstance(value[key], str) for key in _TARGET_OPTIONAL_STRINGS):
        raise _invalid()
    return PackageIntentTarget(
        ecosystem=value["ecosystem"],
        raw_spec=value["raw_spec"],
        extras=tuple(extras),
        editable=value["editable"],
        **{key: value[key] for key in _TARGET_OPTIONAL_STRINGS},
    )


def native_workspace_inventory(
    store: Any,
    workspace_dir: Path,
    *,
    sbom_paths: Sequence[str] = (),
    before_workspace_dir: Path | None = None,
    files_only: bool = False,
    include_lockfile_warnings: bool = False,
    targets_only: bool = False,
    audit_chunked: bool = False,
    package_spec: tuple[str, str] | None = None,
) -> WorkspaceInventory:
    """Return the resident-derived inventory of ``workspace_dir``."""

    # The resident resolves paths against its own working directory, so send
    # absolute paths rather than the caller's relative ones.
    request: dict[str, object] = {
        "workspace_dir": str(Path(workspace_dir).expanduser().absolute()),
        "sbom_paths": [str(path) for path in sbom_paths],
        "files_only": files_only,
        "include_lockfile_warnings": include_lockfile_warnings,
        "targets_only": targets_only,
    }
    if package_spec is not None:
        request["package_spec"] = {"ecosystem": package_spec[0], "spec": package_spec[1]}
    if before_workspace_dir is not None:
        request["before_workspace_dir"] = str(Path(before_workspace_dir).expanduser().absolute())
    guard_home = _resolve_digest_home(Path(store.guard_home) if getattr(store, "guard_home", None) else None)
    if audit_chunked:
        if not targets_only or files_only or package_spec is not None:
            raise _invalid()
        check_audit_deadline()
        status = native_runtime_status(deadline_monotonic=_AUDIT_DEADLINE.get())
        if status.available and status.compatible and status.identity is not None and status.capabilities is not None:
            features = status.capabilities.features
            if _INVENTORY_FEATURE in features and _AUDIT_TARGET_CHUNK_FEATURE not in features:
                audit_chunked = False  # An identified previous runtime only.
    chunks: list[tuple[PackageIntentTarget, ...]] = []
    first: dict[str, Any] | None = None
    items: list[object] = []
    target_items: list[object] = []
    offset = 0
    digest: str | None = None
    for _ in range(_MAX_PAGES):
        check_audit_deadline()
        page_request = {**request, "inventory_offset": offset}
        if digest is not None:
            page_request["inventory_digest"] = digest
        with audit_transport_deadline() as deadline:
            payload = _transport(
                page_request,
                guard_home,
                operation="workspace_audit_target_chunk" if audit_chunked else "workspace_inventory",
                feature=_AUDIT_TARGET_CHUNK_FEATURE if audit_chunked else _INVENTORY_FEATURE,
                error=NativeWorkspaceInventoryError,
                deadline_monotonic=deadline,
            )
        if audit_chunked and set(payload) == {"target_bound_exceeded"} and payload["target_bound_exceeded"] is True:
            raise NativeWorkspaceInventoryError("Native workspace_inventory target exceeds the request bound")
        expected_keys = _PAYLOAD_KEYS | {"audit_chunk_ends"} if audit_chunked else _PAYLOAD_KEYS
        if set(payload) != expected_keys:
            raise _invalid()
        page = payload["inventory"]
        page_targets = payload["scan_targets"]
        next_offset = payload["next_offset"]
        page_digest = payload["inventory_digest"]
        if not isinstance(page, list) or not isinstance(page_targets, list):
            raise _invalid()
        if not isinstance(page_digest, str) or not page_digest.startswith("sha256:"):
            raise _invalid()
        if (targets_only and page) or (page_targets and not targets_only):
            raise _invalid()
        if digest is None:
            first = payload
            digest = page_digest
        elif page_digest != digest:
            raise _invalid()
        items.extend(page)
        if audit_chunked:
            if (
                (next_offset is not None and not page_targets)
                or (
                    next_offset is not None
                    and (type(next_offset) is not int or next_offset != offset + len(page_targets))
                )
                or (offset and not page_targets)
            ):
                raise _invalid()
            ends = payload["audit_chunk_ends"]
            if not isinstance(ends, list):
                raise _invalid()
            start = 0
            for end in ends:
                if type(end) is not int or not start < end <= len(page_targets):
                    raise _invalid()
                chunks.append(tuple(_target(item) for item in page_targets[start:end]))
                start = end
            if start != len(page_targets):
                raise _invalid()
            if not page_targets:
                chunks.append(())
        else:
            target_items.extend(page_targets)
        if next_offset is None:
            break
        if not isinstance(next_offset, int) or isinstance(next_offset, bool) or next_offset <= offset:
            raise _invalid()
        offset = next_offset
    else:
        raise _invalid()
    if first is None:
        raise _invalid()
    warnings = first["lockfile_warnings"]
    if not isinstance(warnings, list):
        raise _invalid()
    if (package_spec is None) != (first["package_target"] is None):
        raise _invalid()
    return WorkspaceInventory(
        manifest_paths=_strings(first["manifest_paths"]),
        lockfile_paths=_strings(first["lockfile_paths"]),
        sbom_paths=_strings(first["sbom_paths"]),
        inventory=tuple(_item(item) for item in items),
        diff=_diff(first["diff"]),
        lockfile_warnings=tuple(_warning(item) for item in warnings),
        scan_targets=(
            tuple(target for chunk in chunks for target in chunk)
            if audit_chunked
            else tuple(_target(item) for item in target_items)
        ),
        package_target=None if package_spec is None else _target(first["package_target"]),
        inventory_digest=str(digest),
        audit_target_chunks=tuple(chunks) if audit_chunked else None,
    )
