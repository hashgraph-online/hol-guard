"""Thin native snapshot build/inspect bridge; no policy decision or admission.

Every snapshot, with or without a business binding, is built and content-checked
by the resident-owned ops. Python never recalculates digests or verdicts."""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from collections.abc import Mapping
from contextvars import ContextVar, Token
from threading import Lock
from typing import TYPE_CHECKING, cast

from .native_policy_snapshot_codec import (
    _canonical_json_bytes_v3,
    _digest_v3,
    _strict_json_loads_v3,
    _valid_digest_v3,
)
from .native_policy_snapshot_constants import (
    BUSINESS_NATIVE_TIMEOUT_SECONDS,
    POLICY_SNAPSHOT_MAX_BYTES,
    NativePolicySnapshotError,
)
from .native_policy_snapshot_policy import GUARD_HOME_SCOPE_FEATURE, materialize_scope_request, policy_scope_fields

if TYPE_CHECKING:
    from pathlib import Path

    from .native_runtime_values import NativeRuntimeStatus

_DEADLINE: ContextVar[float | None] = ContextVar("business_snapshot_deadline", default=None)
_INSPECTED: OrderedDict[tuple[str, str], dict[str, object]] = OrderedDict()
_CACHE_LOCK = Lock()
_CACHE_LIMIT = 128


def begin_business_deadline(deadline: float | None) -> Token[float | None]:
    if deadline is not None and (isinstance(deadline, bool) or not math.isfinite(deadline)):
        raise NativePolicySnapshotError("native_policy_snapshot_deadline_invalid")
    existing = _DEADLINE.get()
    if existing is None:
        chosen = deadline
    elif deadline is None:
        chosen = existing
    else:
        chosen = min(existing, deadline)
    return _DEADLINE.set(chosen)


def end_business_deadline(token: Token[float | None]) -> None:
    _DEADLINE.reset(token)


def _remaining_timeout() -> float:
    deadline = _DEADLINE.get()
    remaining = (
        BUSINESS_NATIVE_TIMEOUT_SECONDS
        if deadline is None
        else min(BUSINESS_NATIVE_TIMEOUT_SECONDS, deadline - time.monotonic())
    )
    if remaining <= 0:
        raise NativePolicySnapshotError("native_policy_snapshot_deadline_exceeded")
    return remaining


_INSPECTION_FIELDS = frozenset(
    {
        "schema",
        "version",
        "authenticity",
        "currentness",
        "snapshot_digest",
        "config_digest",
        "policy_digest",
        "business_policy_present",
    }
)


def capture_business_binding(value: Mapping[str, object]) -> dict[str, object]:
    """Own an immutable-in-flight wire copy; Rust still validates semantics."""

    encoded = _canonical_json_bytes_v3(value)
    if len(encoded) > POLICY_SNAPSHOT_MAX_BYTES:
        raise NativePolicySnapshotError("native_policy_snapshot_too_large")
    result = _strict_json_loads_v3(encoded)
    if not isinstance(result, dict):
        raise NativePolicySnapshotError("native_business_policy_content_invalid")
    return cast(dict[str, object], result)


def _selected_runtime(*, business: bool = True) -> NativeRuntimeStatus:
    from .native_runtime import native_runtime_status

    _remaining_timeout()
    status = native_runtime_status(deadline_monotonic=_DEADLINE.get())
    required = {"native-policy-snapshot-build-v1", "native-policy-snapshot-inspect-v1"}
    if business:
        required.add("native-business-policy-retained-floor-v1")
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or not required <= set(status.capabilities.features)
    ):
        raise NativePolicySnapshotError("native_business_policy_consumer_unavailable")
    return status


def _native_content_operation(
    command: str,
    value: Mapping[str, object],
    *,
    status: NativeRuntimeStatus | None = None,
) -> dict[str, object]:
    from .native_runtime import _run_native_process

    if command not in {"policy-snapshot-build", "policy-snapshot-inspect"}:
        raise NativePolicySnapshotError("native_business_policy_consumer_unavailable")
    selected = status if status is not None else _selected_runtime(business="business_policy" in value)
    assert selected.identity is not None
    # CPython JSON/subprocess serialization creates immutable key copies for
    # constructor requests. Reference cleanup is best effort, not zeroization
    # or isolated custody; the native constructor separately zeroizes its input.
    encoded = _canonical_json_bytes_v3(value)
    if len(encoded) > POLICY_SNAPSHOT_MAX_BYTES:
        raise NativePolicySnapshotError("native_policy_snapshot_too_large")
    output = _run_native_process(
        selected.identity.path,
        (command, "--stdin"),
        input_text=encoded.decode("utf-8"),
        timeout_seconds=_remaining_timeout(),
    )
    if output is None or len(output.encode("utf-8")) > POLICY_SNAPSHOT_MAX_BYTES:
        raise NativePolicySnapshotError("native_business_policy_content_invalid")
    result = _strict_json_loads_v3(output.encode("utf-8"))
    if not isinstance(result, dict):
        raise NativePolicySnapshotError("native_business_policy_content_invalid")
    return cast(dict[str, object], result)


def validate_business_snapshot_content(
    snapshot: Mapping[str, object],
    *,
    allow_empty_mac: bool = False,
    verify_digests: bool = True,
    deadline_monotonic: float | None = None,
) -> None:
    token = begin_business_deadline(deadline_monotonic)
    try:
        _validate_business_snapshot_content(snapshot, allow_empty_mac=allow_empty_mac, verify_digests=verify_digests)
    finally:
        end_business_deadline(token)


def _validate_business_snapshot_content(
    snapshot: Mapping[str, object],
    *,
    allow_empty_mac: bool,
    verify_digests: bool,
) -> None:
    """Validate content with Rust; does not authenticate MAC or currentness."""

    value = dict(snapshot)
    if allow_empty_mac:
        integrity = value.get("integrity")
        if isinstance(integrity, Mapping) and integrity.get("mac") == "":
            value["integrity"] = {**integrity, "mac": "0" * 64}
    status = _selected_runtime(business="business_policy" in value)
    assert status.identity is not None
    digest = _digest_v3(value)
    key = (status.identity.sha256, digest)
    with _CACHE_LOCK:
        cached = _INSPECTED.get(key)
        result = dict(cached) if cached is not None else None
        if cached is not None:
            _INSPECTED.move_to_end(key)
    if result is None:
        result = _native_content_operation("policy-snapshot-inspect", value, status=status)
    if (
        set(result) != _INSPECTION_FIELDS
        or result.get("schema") != "guard-native-policy-content-inspection.v1"
        or type(result.get("version")) is not int
        or result.get("version") != 1
        or result.get("authenticity") != "not_checked"
        or result.get("currentness") != "not_checked"
        or result.get("business_policy_present") is not ("business_policy" in value)
        or any(
            not _valid_digest_v3(result.get(field)) for field in ("snapshot_digest", "config_digest", "policy_digest")
        )
        or result.get("snapshot_digest") != digest
    ):
        raise NativePolicySnapshotError("native_business_policy_content_invalid")
    if verify_digests and any(result[field] != snapshot.get(field) for field in ("config_digest", "policy_digest")):
        raise NativePolicySnapshotError("native_policy_snapshot_digest_mismatch")
    # Cache only finite content projections, never MAC authentication or time
    # admission. Each caller still performs its own requested digest checks.
    with _CACHE_LOCK:
        _INSPECTED[key] = dict(result)
        _INSPECTED.move_to_end(key)
        while len(_INSPECTED) > _CACHE_LIMIT:
            _INSPECTED.popitem(last=False)


def build_native_business_snapshot(
    request: Mapping[str, object],
    *,
    guard_home: Path | None = None,
    deadline_monotonic: float | None = None,
) -> dict[str, object]:
    token = begin_business_deadline(deadline_monotonic)
    try:
        return _build_native_business_snapshot(request, guard_home=guard_home)
    finally:
        end_business_deadline(token)


def _build_native_business_snapshot(request: Mapping[str, object], *, guard_home: Path | None) -> dict[str, object]:
    """Forward a typed constructor request, then verify returned binding/content."""

    status = _selected_runtime(business="business_policy" in request)
    assert status.capabilities is not None
    if guard_home is not None:
        native_scope = GUARD_HOME_SCOPE_FEATURE in status.capabilities.features
        request = {**request, **policy_scope_fields(guard_home, native_scope=native_scope)}
    result = _native_content_operation("policy-snapshot-build", request, status=status)
    for field in (
        "generation",
        "runtime_identity",
        "rule_digest",
        "mode",
        "effective_policy",
        "issued_at_ms",
        "expires_at_ms",
        "business_policy",
        "command_extensions",
    ):
        if (field in result) != (field in request) or result.get(field) != request.get(field):
            raise NativePolicySnapshotError("native_business_policy_content_invalid")
    if "guard_home" not in request and result.get("scope_contract") != request.get("scope_contract"):
        raise NativePolicySnapshotError("native_business_policy_content_invalid")
    if "business_policy" in result:
        # The constructor already ran the resident's full validation and the
        # caller re-checks the MAC. A business binding additionally takes the
        # inspection exchange so its retained-floor projection is confirmed.
        validate_business_snapshot_content(result)
    return cast(dict[str, object], result)


def materialize_native_snapshot(request: Mapping[str, object]) -> dict[str, object]:
    """Have the resident reuse or commit the generation-bound snapshot.

    The runtime prints its refusal code on stderr; that code is the answer, so
    it is raised as is rather than collapsed into a generic failure.
    """

    from .native_policy_snapshot_windows_key import _reported_code
    from .native_runtime import _run_native_process_result

    status = _selected_runtime(business="business_policy" in request)
    assert status.identity is not None and status.capabilities is not None
    if "native-policy-snapshot-materialize-v1" not in status.capabilities.features:
        raise NativePolicySnapshotError("native_business_policy_consumer_unavailable")
    request = materialize_scope_request(request, status.capabilities.features)
    timeout = _remaining_timeout()
    # The runtime gives up on a held generation lock well inside the time this
    # process may run, so contention is reported as such and never cut off
    # mid-commit.
    encoded = _canonical_json_bytes_v3({**request, "lock_wait_ms": int(timeout * 800)})
    if len(encoded) > POLICY_SNAPSHOT_MAX_BYTES:
        raise NativePolicySnapshotError("native_policy_snapshot_too_large")
    result = _run_native_process_result(
        status.identity.path,
        ("policy-snapshot-materialize", "--stdin"),
        input_text=encoded.decode("utf-8"),
        timeout_seconds=timeout,
        output_limit=POLICY_SNAPSHOT_MAX_BYTES,
    )
    if result.timed_out:
        raise NativePolicySnapshotError("native_policy_snapshot_deadline_exceeded")
    if result.returncode != 0 or result.output_limit_exceeded or result.containment_failed or not result.stdout:
        code = _reported_code(result.stderr)
        # A request the runtime could not read carries content it refused.
        if code is None or code == "native_policy_snapshot_build_invalid":
            code = "native_business_policy_content_invalid"
        raise NativePolicySnapshotError(code)
    snapshot = _strict_json_loads_v3(result.stdout.encode("utf-8"))
    if not isinstance(snapshot, dict):
        raise NativePolicySnapshotError("native_business_policy_content_invalid")
    return cast(dict[str, object], snapshot)
