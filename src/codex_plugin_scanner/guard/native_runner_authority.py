"""Typed client for the native ``guard run`` authority owner; no Python verdicts.

Rust owns the authority transforms of the guard-run flow: composing runtime
detector authority, binding it into per-artifact decisions, recording terminal
approval-claim failures, classifying saved claims, trusted request overrides,
the pre/post-claim launch-authority signature, the final authority gate and the
policy-shadow comparison. Python ships typed inputs, binds each answer to its
request by ``request_id`` and canonical ``request_sha256``, and merges the
returned patch. Any transport, scope or binding failure raises
``NativeRunnerAuthorityError`` (a ``ValueError``); callers treat it as a refusal
to launch. Nothing here ever computes an action, reason or signature locally.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .native_context import (
    _native_runtime_status_memo,
    _resolve_digest_home,
)
from .native_resident_decision import BoundCall, bound_resident_call
from .native_resident_wire import _TRANSPORT
from .native_runtime import NativeRuntimeStatus

_FEATURE = "runner-authority-v1"
_REQUEST_SCHEMA = "guard-runner-authority-request.v1"
_RESULT_SCHEMA = "guard-runner-authority-result.v1"
_MAX_REQUEST_BYTES = 4 * 1024 * 1024
# The authority answer gates a launch, so a slow resident fails closed rather
# than degrading; the budget is generous but bounded below the resident cap.
_TIMEOUT_SECONDS = 5.0
# Kinds that run a bounded child process (a hook canary, an interpreter probe, a
# CLI probe) widen their budget past the default resident cap; this bounds them.
_MAX_BUDGET_MS = 60_000


class NativeRunnerAuthorityError(ValueError):
    """The native owner could not supply a bound, typed runner-authority answer."""


class NativeRunnerAuthorityRefusalError(NativeRunnerAuthorityError):
    """A healthy owner, or the bounded encoder, refused invalid input."""


_CALL = BoundCall(
    operation="runner_authority",
    feature=_FEATURE,
    prefix="native_runner_authority",
    result_schema=_RESULT_SCHEMA,
    max_request_bytes=_MAX_REQUEST_BYTES,
    timeout_seconds=_TIMEOUT_SECONDS,
    error=NativeRunnerAuthorityError,
    refusal=NativeRunnerAuthorityRefusalError,
    sha_prefix="",
    # Rust bounds the ASCII-escaped request: refuse it as too large here first.
    bound_canonical=True,
    clock_after_prerequisite=True,
    max_budget_ms=_MAX_BUDGET_MS,
)


def _owner_context(
    context: object, status: NativeRuntimeStatus, helper: NativeRuntimeStatus, failure: str
) -> dict[str, Any]:
    from .native_caller import runtime_facts

    # The renderer must see its own verified path and features.
    # Never mutate the caller's environment or rebind a stale identity.
    if not isinstance(context, dict) or not isinstance(context.get("env"), dict):
        raise NativeRunnerAuthorityError(failure)
    caller = context.get("caller")
    facts = runtime_facts(helper)
    if facts is None or not isinstance(caller, dict) or caller.get("native_runtime") != runtime_facts(status):
        raise NativeRunnerAuthorityError(failure)
    env = dict(context["env"])
    if "HOL_GUARD_NATIVE_BINARY" in env:
        env["HOL_GUARD_NATIVE_BINARY"] = facts["path"]
    return {**context, "caller": {**caller, "native_runtime": facts}, "env": env}


def installation_context(context: dict[str, object], harness: str, *, deadline: float | None) -> dict[str, object]:
    """Reconstruct the caller stamp used by the fresh install owner."""
    from .native_caller import runtime_facts
    from .native_runtime import native_bundled_helper_status, native_runtime_status

    status = _native_runtime_status_memo() if deadline is None else native_runtime_status(deadline_monotonic=deadline)
    for kind, name, op, feature, failure in _TRANSPORT["fresh_owners"]:
        if (kind, name, op) != ("harness_adapter", harness, "adapter_install"):
            continue
        if not status.available or not status.compatible or status.identity is None or status.capabilities is None:
            raise NativeRunnerAuthorityError(failure)
        if feature in status.capabilities.features:
            return context
        limit = time.monotonic() + _TIMEOUT_SECONDS
        helper = native_bundled_helper_status(deadline_monotonic=limit if deadline is None else min(limit, deadline))
        if helper.manifest is None or helper.capabilities is None or feature not in helper.capabilities.features:
            raise NativeRunnerAuthorityError(failure)
        owner = _owner_context(context, status, helper, failure)
        owner["selected_before_install"] = runtime_facts(status)
        return owner
    raise NativeRunnerAuthorityError("native_install_owner_unavailable")


def native_runner_authority(
    kind: str,
    args: Mapping[str, Any],
    guard_home: Path | None = None,
    timeout_seconds: float | None = None,
    *,
    deadline_monotonic: float | None = None,
    extra_features: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Run one authority ``kind`` in the resident and return its bound payload.

    ``timeout_seconds`` widens the per-call budget for file-heavy kinds; the
    envelope deadline stays bounded by the resident call cap. A caller's
    ``deadline_monotonic`` only ever shortens it.
    """

    guard_home = _resolve_digest_home(guard_home)
    if kind in {
        "projection_surfaces_batch",
        "projection_artifact_surfaces",
    }:
        guard_home = _projection_carrier_home(guard_home)
    # These passive reads need no host fields before dispatch. Let the bound
    # call cap even a cold capability probe by the caller's remaining time.
    # First-time verifier-key provisioning still has a separate allowance.
    use_bounded_probe = deadline_monotonic is not None and kind in {
        "continuation_application",
        "harness_diagnostics",
        "fleet_extension_rows",
        "fleet_inventory_rows",
    }
    if kind == "harness_adapter" and args.get("op") == "describe" and deadline_monotonic is not None:
        use_bounded_probe = True
    status = None if use_bounded_probe else _native_runtime_status_memo()
    publication = _TRANSPORT["repair_publication"]
    fields = dict(args)
    required, failure = None, "native_repair_publication_unavailable"
    if kind == "transition_files" and args.get("op") in publication["operations"]:
        required = publication["feature"]
    elif "owner" not in args and args.get("held_dirs") == []:
        for operation_kind, harness, op, feature, error in _TRANSPORT["fresh_owners"]:
            if (kind, args.get("harness"), args.get("op")) == (operation_kind, harness, op):
                required, failure = feature, error
                break
    if (
        (required or kind in _TRANSPORT["snapshot_kinds"])
        and status is not None
        and status.available
        and status.compatible
        and status.identity is not None
        and (
            (kind in _TRANSPORT["snapshot_kinds"] and status.manifest is None)
            or (required and status.capabilities is not None and required not in status.capabilities.features)
        )
    ):
        # Select the packaged client before dispatch. Never retry a refusal.
        from .native_runtime import native_bundled_helper_status

        # Bound the probe separately so it cannot truncate a publication's budget.
        now = time.monotonic()
        limit = now + (_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds)
        deadline_monotonic = limit if deadline_monotonic is None else min(limit, deadline_monotonic)
        helper = native_bundled_helper_status(deadline_monotonic=min(deadline_monotonic, now + _TIMEOUT_SECONDS))
        if helper.manifest is not None and helper.compatible and helper.available:
            if required and kind == "harness_adapter":
                fields["context"] = _owner_context(fields.get("context"), status, helper, failure)
            status = helper
    # Select before claiming. A missing or changed owner may never cause a
    # second claim, a separate journal write or a client-side retirement.
    if required and (status is None or status.capabilities is None or required not in status.capabilities.features):
        raise NativeRunnerAuthorityError(failure)
    if (
        "windows" not in fields
        and (kind == "codex_hook_owners" or (kind == "transition_files" and fields.get("op") == "publication_observe"))
        and status is not None
        and status.capabilities is not None
    ):
        # A newer launcher can still share a home with an older resident that
        # requires this field. Forward the host target reported by Rust.
        fields["windows"] = "windows" in status.capabilities.target.split("-")
    if kind == "transition_files" and fields.get("op") == "publication_observe" and "expected_artifact" in fields:
        if "frozen" in fields or "runtime_path" in fields:
            raise NativeRunnerAuthorityError("admission_hook_binding_invalid")
        if status is None or status.capabilities is None:
            raise NativeRunnerAuthorityError("admission_hook_binding_invalid")
        if _TRANSPORT["observer_artifact"] not in status.capabilities.features:
            # A retained executable has no source path. Encode the older wire
            # format before dispatch, never retry an observer after a launch.
            binding = dict(fields.pop("expected_artifact"))
            binding["sha256"] = binding.pop("executable_sha256")
            fields["frozen"] = {"executable": binding["executable"], "artifact": binding}
    request: dict[str, Any] = {
        "schema": _REQUEST_SCHEMA,
        "request_id": uuid.uuid4().hex,
        "guard_home": str(guard_home),
        "kind": kind,
        "args": fields,
    }
    reply = bound_resident_call(
        _CALL,
        request,
        guard_home=guard_home,
        status=status,
        timeout_seconds=timeout_seconds,
        deadline_monotonic=deadline_monotonic,
        extra_features=extra_features,
        cold_start=True,
    )
    return reply.payload()


def _projection_carrier_home(requested: Path) -> Path:
    """Pure field projection prefers an initialized carrier over signing-state creation.

    When neither the requested home nor the default carrier is initialized, the
    requested home is returned so the resident prerequisite provisions it, as
    the write path that follows would do anyway.
    """
    from .native_policy_snapshot_constants import NATIVE_POLICY_VERIFIER_KEY_NAME, NATIVE_RUNTIME_STATE_DIRECTORY

    key = Path(NATIVE_RUNTIME_STATE_DIRECTORY) / NATIVE_POLICY_VERIFIER_KEY_NAME
    if os.path.lexists(requested / key):
        return requested
    carrier = _resolve_digest_home(None)
    return carrier if os.path.lexists(carrier / key) else requested
