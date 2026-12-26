"""Per-workspace readiness for the home-wide native policy snapshot."""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .mdm.runtime_request import runtime_answer
from .native_context import ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_guard_config import WORKSPACE_CONFIG_FILENAMES
from .native_policy_publisher_transitions import (
    WORKSPACE_PROBE,
    WORKSPACE_PROMOTE,
    WORKSPACE_REGISTER,
    loaded_transitions,
    publisher_transitions,
)
from .native_runtime import native_runtime_status

if TYPE_CHECKING:
    from .native_policy_snapshot_publisher import NativePolicySnapshotPublisher
    from .native_runtime_values import NativeRuntimeStatus


_OVERLAY_READINESS_BUDGET_SECONDS = 0.15
_REGISTRATION_FEATURE = "native-hook-workspace-registration-plan-v1"
_LEGACY_OVERLAY_PLAN_COMMAND = "hook-workspace-overlay-plan"
_RESULT_SCHEMA = "guard-hook-workspace-overlay-readiness-result.v1"


@dataclass(frozen=True, slots=True)
class _OverlayBinding:
    registration: str
    snapshot: bool
    ancestor_prefix_bytes: frozenset[int]
    watch_absent: frozenset[str]
    ancestor: Path | None = None


@dataclass(frozen=True, slots=True)
class _MonitoredReadiness:
    binding: _OverlayBinding


def _input_stats_show_no_overlay(binding: _OverlayBinding, stats: Iterable[tuple[str, object]]) -> bool:
    return binding.watch_absent <= {path for path, metadata in stats if metadata is None}


def _decode_binding(candidate: Path, value: object, *, hint: bool = False) -> _OverlayBinding | None:
    if not isinstance(value, dict) or value.get("workspace") != str(candidate):
        return None
    snapshot = value.get("snapshot")
    prefixes = value.get("ancestor_prefix_bytes")
    paths = value.get("watch_absent")
    if (
        not isinstance(snapshot, bool)
        or not isinstance(prefixes, list)
        or not isinstance(paths, list)
        or len(paths) != len(WORKSPACE_CONFIG_FILENAMES)
        or not all(isinstance(path, str) and path for path in paths)
        or set(paths) != {str(candidate / name) for name in WORKSPACE_CONFIG_FILENAMES}
    ):
        return None
    encoded = str(candidate).encode("utf-8")
    anchor_size = len(candidate.anchor.encode("utf-8"))
    previous = len(encoded)
    for size in prefixes:
        if type(size) is not int or not 0 < size < previous:
            return None
        if size != anchor_size and encoded[size] != ord(os.sep):
            return None
        previous = size
    registration = value.get("registration")
    if registration not in ("publish", "defer_until_probed", "defer_and_retain"):
        return None
    # A registration hint is never a publisher observation, even if a
    # malformed frame instructs us to retain it for subsequent timeouts.
    if hint and registration == "defer_and_retain":
        return None
    if registration != "publish" and not (snapshot or prefixes):
        return None
    return _OverlayBinding(registration, snapshot, frozenset(prefixes), frozenset(paths))


def _registration_readiness(candidate: Path, probe: object) -> _OverlayBinding | None:
    # Earlier daemons do not bind their hints. Probe again instead.
    if not isinstance(probe, dict) or probe.get("workspace") != str(candidate):
        return None
    observed = probe.get("observed_at_unix_ns")
    expires = probe.get("expires_at_unix_ns")
    if (
        type(observed) is not int
        or type(expires) is not int
        or not observed <= time.time_ns() < expires <= observed + int(_OVERLAY_READINESS_BUDGET_SECONDS * 1e9)
    ):
        return None
    return _decode_binding(candidate, probe.get("binding"), hint=True)


def _workspace_overlay_readiness(
    publisher: NativePolicySnapshotPublisher, candidate: Path, deadline: float | None
) -> object:
    now = time.monotonic()
    probe_deadline = now + _OVERLAY_READINESS_BUDGET_SECONDS
    if deadline is not None:
        probe_deadline = min(probe_deadline, deadline)
    if probe_deadline <= now:
        return None
    guard_home = publisher.guard_home
    if not ensure_resident_prerequisite(guard_home, store=publisher.store):
        return None
    status = native_runtime_status(deadline_monotonic=probe_deadline)
    timeout_seconds = probe_deadline - time.monotonic()
    if timeout_seconds <= 0:
        return None
    request_id = uuid.uuid4().hex
    received = False

    def mark_response() -> None:
        nonlocal received
        received = True

    try:
        result = _resident_request(
            operation="hook_workspace_overlay_readiness",
            request={
                "schema": "guard-hook-workspace-overlay-readiness-request.v1",
                "request_id": request_id,
                "workspace": str(candidate),
            },
            guard_home=guard_home,
            timeout_seconds=timeout_seconds,
            required_feature="hook-workspace-overlay-readiness-v1",
            response_schema=_RESULT_SCHEMA,
            record_resilience=False,
            status=status,
            on_response=mark_response,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return False if received else None
    if result is None:
        return False if received else None
    if result.get("request_id") != request_id:
        return False
    previous = result.get("binding")
    if "binding" not in result or (isinstance(previous, dict) and "registration" not in previous):
        result = _legacy_overlay_plan(candidate, result, request_id, probe_deadline)
        if isinstance(previous, dict):
            # A planner upgrade must never expand the earlier resident's grant.
            planned = result.get("binding") if result is not None else None
            if not isinstance(planned, dict):
                return False
            original = _decode_binding(candidate, {**previous, "registration": planned.get("registration")})
            if original is None or original != _decode_binding(candidate, planned):
                return False
            return _match_ack(publisher, candidate, original, probe_deadline)
    # An answered but invalid probe must invalidate any cached coverage.
    binding = _decode_binding(candidate, result.get("binding")) if result is not None else None
    return _match_ack(publisher, candidate, binding, probe_deadline) if binding is not None else False


def _match_ack(
    publisher: NativePolicySnapshotPublisher, candidate: Path, binding: _OverlayBinding, deadline: float
) -> _OverlayBinding:
    if not binding.ancestor_prefix_bytes:
        return binding
    with publisher._condition:
        if binding.snapshot and publisher._acked and publisher._snapshot is not None:
            return binding
        settled = publisher._workspace_paths - publisher._pending_workspace_paths
    if not settled or time.monotonic() >= deadline:
        return binding
    request_id = uuid.uuid4().hex
    try:
        result = runtime_answer(
            "native-hook-workspace-ack-match-v1",
            _LEGACY_OVERLAY_PLAN_COMMAND,
            {
                "request_id": request_id,
                "workspace": str(candidate),
                "ancestor_prefix_bytes": sorted(binding.ancestor_prefix_bytes),
                "settled": [str(path) for path in settled],
            },
            output_limit=256 * 1024,
            deadline=deadline,
            allow_bundled_helper=True,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return binding
    if (
        result is None
        or result.get("schema") != _RESULT_SCHEMA
        or result.get("status") != "ok"
        or result.get("request_id") != request_id
        or result.get("workspace") != str(candidate)
        or time.monotonic() >= deadline
    ):
        return binding
    key = result.get("ancestor")
    if not isinstance(key, str) or Path(key) not in settled:
        return binding
    return replace(binding, ancestor=Path(key))


def _legacy_overlay_plan(
    candidate: Path, reply: dict[str, object], request_id: str, deadline: float
) -> dict[str, object] | None:
    key = "reuse_with" if "reuse_with" in reply else "readiness"
    if key not in reply or time.monotonic() >= deadline:
        return None
    try:
        result = runtime_answer(
            _REGISTRATION_FEATURE,
            _LEGACY_OVERLAY_PLAN_COMMAND,
            {"request_id": request_id, "workspace": str(candidate), key: reply[key]},
            output_limit=256 * 1024,
            deadline=deadline,
            allow_bundled_helper=True,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    if (
        result is None
        or result.get("schema") != _RESULT_SCHEMA
        or result.get("status") != "ok"
        or result.get("request_id") != request_id
        or time.monotonic() >= deadline
    ):
        return None
    return result


def _readiness_or_last_proven(publisher: NativePolicySnapshotPublisher, candidate: Path, readiness: object) -> object:
    """``readiness``, or the deferred workspace's last proven answer when the probe gave none.

    A probe that gets no answer in its budget, as on a loaded host, proves
    nothing about the directory. A monitored workspace already proved it had
    no overlay, and the publisher's input fingerprint watches its overlay
    files like any registered workspace's, so a file added since triggers a
    publish. Treating the missing answer as an overlay instead sent every such
    hook to wait for a publish that outlives its deadline. An answer that the
    directory has an overlay or a link is never replaced. Call with the
    publisher's condition held.
    """

    if readiness is not None or candidate not in publisher._deferred_workspace_paths:
        return readiness
    cached = publisher._deferred_workspace_readiness.get(candidate)
    plan = loaded_transitions()
    if plan is None or cached is None:
        return None
    monitored = isinstance(cached, _MonitoredReadiness)
    fingerprint = publisher._input_fingerprint
    absent = monitored and fingerprint is not None and _input_stats_show_no_overlay(cached.binding, fingerprint[0])
    if plan.cache[monitored, fingerprint is not None, absent] == "invalidate":
        publisher._deferred_workspace_readiness.pop(candidate, None)
        return None
    return cached.binding if monitored else None


def _drop_deferred_locked(publisher: NativePolicySnapshotPublisher, candidate: Path) -> None:
    publisher._deferred_workspace_paths.discard(candidate)
    publisher._deferred_workspace_readiness.pop(candidate, None)


class NativePolicySnapshotWorkspaceReadinessMixin:
    """Gate only a newly observed workspace while its overlay is published.

    The snapshot merges every registered workspace overlay strictest-first.
    A new workspace may add a stricter overlay, so its own hooks must wait
    for an ACK that compiled it. Workspaces already compiled into the ACKed
    snapshot keep that exact authority meanwhile: withdrawing it home-wide
    stalls every concurrent harness, and bumping the publish epoch discards
    in-flight ACKs so a stream of new workspaces can starve readiness.
    """

    def workspace_planner_runtime_status(self) -> NativeRuntimeStatus | None:
        """Read the verified runtime for pure planning while publication is pending."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            status: NativeRuntimeStatus | None = publisher._last_runtime_status
            if (
                publisher._closed
                or status is None
                or not getattr(status, "available", False)
                or not getattr(status, "compatible", False)
                or getattr(status, "identity", None) is None
                or getattr(status, "capabilities", None) is None
            ):
                return None
            return status

    def workspace_registration_receipt(self, workspace: Path | None) -> dict[str, str] | None:
        """Bind a convergence step to this publisher's registered workspace."""
        if workspace is None:
            return None
        publisher = cast("NativePolicySnapshotPublisher", self)
        candidate = publisher._resolved_workspace(workspace)
        with publisher._condition:
            if publisher._closed or candidate not in publisher._workspace_paths:
                return None
            return {"publisher": publisher._workspace_registration_owner, "workspace": str(candidate)}

    def register_workspace(
        self,
        workspace: Path | None,
        *,
        deadline: float | None = None,
        registration_probe: object = None,
    ) -> bool:
        """Track workspace override files without reading them on a hook."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        if workspace is None:
            return False
        candidate = publisher._resolved_workspace(workspace)
        with publisher._condition:
            probe = WORKSPACE_PROBE[
                candidate in publisher._workspace_paths,
                candidate in publisher._deferred_workspace_paths,
                publisher._acked,
                not publisher._workspace_paths.issubset(publisher._pending_workspace_paths),
            ]
            if probe == "unchanged":
                return False
        readiness: object = None
        if probe == "scan" and publisher_transitions(deadline=deadline) is not None:
            if deadline is None or time.monotonic() < deadline:
                readiness = _registration_readiness(candidate, registration_probe)
            if isinstance(readiness, _OverlayBinding):
                limit = time.monotonic() + _OVERLAY_READINESS_BUDGET_SECONDS
                readiness = _match_ack(
                    publisher, candidate, readiness, limit if deadline is None else min(limit, deadline)
                )
            else:
                readiness = _workspace_overlay_readiness(publisher, candidate, deadline)
        with publisher._condition:
            readiness = _readiness_or_last_proven(publisher, candidate, readiness)
            registration = publisher._registration_locked(candidate, readiness)
            action = WORKSPACE_REGISTER[
                candidate in publisher._workspace_paths,
                candidate in publisher._deferred_workspace_paths,
                registration == "publish",
            ]
            if action == "unchanged":
                return False
            if action == "promote":
                # A deferred workspace gained an overlay; it now needs its own ACK.
                _drop_deferred_locked(publisher, candidate)
                registered = False
            else:
                publisher._workspace_paths.add(candidate)
                publisher._pending_workspace_paths.add(candidate)
                # Re-read input files including this workspace's overlays.
                publisher._input_fingerprint = None
                registered = True
                if action == "defer":
                    # The current ACK already carries this workspace's policy.
                    # A publish now would supersede the generation its hooks
                    # are presenting, so it compiles with the next publish.
                    publisher._deferred_workspace_paths.add(candidate)
                    # Even a resident probe predates the first watcher sample.
                    # Only admission can seed monitored timeout coverage.
                    return True
            if publisher._closed:
                return registered
            publisher._queue_pending_workspace_publish_locked()
            publisher._condition.notify_all()
        publisher._publish_event.set()
        return registered

    def workspace_policy_pending(self, workspace: Path | None) -> bool:
        """True until an ACKed snapshot compiled this workspace's overlays."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        if workspace is None:
            return False
        candidate = publisher._resolved_workspace(workspace)
        with publisher._condition:
            return candidate in publisher._pending_workspace_paths

    def current_covered_workspace_binding(
        self,
        workspace: Path,
        *,
        include_proof: bool = False,
        probe_deadline: float | None = None,
        established_only: bool = False,
        settled_only: bool = False,
    ) -> dict[str, object] | None:
        """Read the current ACK, optionally probing a deferred workspace within budget."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        candidate = publisher._resolved_workspace(workspace)
        with publisher._condition:
            if candidate not in publisher._workspace_paths:
                return None
            proof_workspace = candidate if include_proof else None
            if candidate not in publisher._pending_workspace_paths:
                return publisher.current_snapshot_binding(readiness_workspace=proof_workspace)
            if settled_only:
                return None
            # A registration hint alone has not been sampled by the watcher.
            # The hot path can reuse only settled or actively monitored coverage.
            if established_only and not isinstance(
                publisher._deferred_workspace_readiness.get(candidate), _MonitoredReadiness
            ):
                return None
            readiness = _readiness_or_last_proven(publisher, candidate, None)
            if publisher._registration_locked(candidate, readiness) != "publish":
                return publisher.current_snapshot_binding(readiness_workspace=proof_workspace)
            if established_only or probe_deadline is None or candidate not in publisher._deferred_workspace_paths:
                return None

        # A registration hint may precede the first overlay sample. Use a
        # fresh probe for this read without caching it for future timeouts.
        observed = _workspace_overlay_readiness(publisher, candidate, probe_deadline)
        with publisher._condition:
            if candidate not in publisher._workspace_paths:
                return None
            if candidate in publisher._pending_workspace_paths:
                if candidate not in publisher._deferred_workspace_paths:
                    return None
                readiness = _readiness_or_last_proven(publisher, candidate, observed)
                if publisher._registration_locked(candidate, readiness) == "publish":
                    if observed is not None:
                        self._queue_deferred_workspace_publish(candidate)
                    return None
            return publisher.current_snapshot_binding(readiness_workspace=proof_workspace)

    def workspace_admissible_without_overlay(self, workspace: Path | None, *, deadline: float | None = None) -> bool:
        """True when the ACKed snapshot already holds this pending workspace's policy.

        A workspace config reads only that directory's own overlay files, and
        the snapshot merges every overlay strictest-first over the home config.
        A canonical directory that has no overlay file therefore contributes
        nothing beyond the home config, so its hooks may use the current ACK
        until a later publish compiles it. That holds below an already compiled
        workspace, or where no ancestor holds an overlay; below an unsettled
        overlay the directory waits, since that overlay joins the merge once it
        settles. Any overlay entry, read error, symlink or junction keeps the
        workspace gated on its own ACK.
        """

        publisher = cast("NativePolicySnapshotPublisher", self)
        if workspace is None:
            return False
        candidate = publisher._resolved_workspace(workspace)
        with publisher._condition:
            if candidate not in publisher._deferred_workspace_paths:
                return False
            fingerprint = publisher._input_fingerprint
        observed = _workspace_overlay_readiness(publisher, candidate, deadline)
        with publisher._condition:
            readiness = _readiness_or_last_proven(publisher, candidate, observed)
            if (
                candidate in publisher._deferred_workspace_paths
                and publisher._registration_locked(candidate, readiness) != "publish"
            ):
                cached = publisher._deferred_workspace_readiness.get(candidate)
                # A hinted registration can establish no timeout fallback until
                # the watcher has sampled both absent overlay paths.
                plan = loaded_transitions()
                if isinstance(observed, _OverlayBinding) and plan is not None:
                    action = plan.monitor[
                        observed.registration == "defer_and_retain",
                        cached is None or isinstance(cached, _MonitoredReadiness),
                        fingerprint is not None and fingerprint is publisher._input_fingerprint,
                        fingerprint is not None and _input_stats_show_no_overlay(observed, fingerprint[0]),
                    ]
                    if action == "monitor":
                        publisher._deferred_workspace_readiness[candidate] = _MonitoredReadiness(observed)
                return True
        # The hook now waits for an ACK that compiles this workspace. A
        # deferred workspace queues no publish of its own, so without this the
        # wait would sit out the whole hook budget, as it would when the probe
        # missed its budget or the directory gained an overlay file.
        self._queue_deferred_workspace_publish(candidate)
        return False

    def _queue_deferred_workspace_publish(self, candidate: Path) -> None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            if WORKSPACE_PROMOTE[candidate in publisher._deferred_workspace_paths, publisher._closed] != "queue":
                return
            _drop_deferred_locked(publisher, candidate)
            publisher._input_fingerprint = None
            publisher._queue_pending_workspace_publish_locked()
            publisher._condition.notify_all()
        publisher._publish_event.set()

    def _registration_locked(self, candidate: Path, readiness: object) -> str:
        """Apply the native instruction only while its ACK key remains live."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        plan = loaded_transitions()
        if not isinstance(readiness, _OverlayBinding) or plan is None:
            return "publish"
        acknowledged = publisher._acked and publisher._snapshot is not None
        key = readiness.ancestor
        settled = (
            key is not None and key in publisher._workspace_paths and key not in publisher._pending_workspace_paths
        )
        if plan.registration[readiness.snapshot, acknowledged, settled] == "reuse":
            return readiness.registration
        return "publish"

    def _queue_pending_workspace_publish_locked(self) -> None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        snapshot = publisher._snapshot
        generation = snapshot.get("generation") if snapshot is not None else None
        if publisher._acked and isinstance(generation, int) and generation > 0:
            publisher._renewal_after_generation = generation
        publisher._retry_not_before_monotonic = publisher._monotonic_clock()
        publisher._failure_count = 0
        # The queued publish supersedes an earlier attempt's error. Hooks for
        # the pending workspace wait for it instead of failing on stale state;
        # admission still requires an ACK that compiled the workspace.
        publisher._last_error = None

    def _commit_workspace_readiness_locked(self, compiled_workspaces: frozenset[Path]) -> None:
        """Release workspaces compiled into the ACK; requeue later arrivals."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        publisher._pending_workspace_paths.difference_update(compiled_workspaces)
        publisher._deferred_workspace_paths.intersection_update(publisher._pending_workspace_paths)
        for settled in set(publisher._deferred_workspace_readiness) - publisher._deferred_workspace_paths:
            del publisher._deferred_workspace_readiness[settled]
        if publisher._pending_workspace_paths - publisher._deferred_workspace_paths:
            publisher._queue_pending_workspace_publish_locked()
            publisher._publish_event.set()
