"""Per-workspace readiness for the home-wide native policy snapshot."""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .mdm.runtime_request import runtime_answer
from .native_context import ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_runtime import native_runtime_status

if TYPE_CHECKING:
    from .native_policy_snapshot_publisher import NativePolicySnapshotPublisher
    from .native_runtime_values import NativeRuntimeStatus


_OVERLAY_READINESS_BUDGET_SECONDS = 0.15
_SETTLED_ANCESTOR = "settled_ancestor"
_ACKNOWLEDGED_SNAPSHOT = "acknowledged_snapshot"
_REUSE_BASES = frozenset({_SETTLED_ANCESTOR, _ACKNOWLEDGED_SNAPSHOT})
_LEGACY_OVERLAY_PLAN_FEATURE = "native-hook-workspace-overlay-plan-v1"
_LEGACY_OVERLAY_PLAN_COMMAND = "hook-workspace-overlay-plan"
_RESULT_SCHEMA = "guard-hook-workspace-overlay-readiness-result.v1"


@dataclass(frozen=True, slots=True)
class _MonitoredReadiness:
    bases: object


def _input_stats_show_no_overlay(
    publisher: NativePolicySnapshotPublisher, workspace: Path, stats: Iterable[tuple[str, object]]
) -> bool:
    paths = {str(path) for path in publisher._overlay_paths((workspace,))}
    return paths <= {path for path, metadata in stats if path in paths and metadata is None}


def _decode_reuse_bases(value: object) -> frozenset[str] | None:
    if isinstance(value, list) and all(isinstance(basis, str) and basis in _REUSE_BASES for basis in value):
        return frozenset(value)
    return None


def _registration_readiness(candidate: Path, probe: object) -> frozenset[str] | None:
    # The daemon attaches this observation only to its internal begin call.
    # An older worker ignores it. An expired or mismatched answer takes the
    # normal probe path, including after time spent in the worker queue.
    if not isinstance(probe, dict) or probe.get("workspace") != str(candidate):
        return None
    observed_at = probe.get("observed_at_unix_ns")
    if type(observed_at) is not int or not 0 <= time.time_ns() - observed_at < 150_000_000:
        return None
    return _decode_reuse_bases(probe.get("reuse_with"))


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
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    if not result or result.get("request_id") != request_id:
        return None
    if "reuse_with" not in result:
        result = _legacy_overlay_plan(result.get("readiness"), request_id, probe_deadline)
        if result is None:
            return frozenset()
    # An answered probe with a malformed plan clears previously proved coverage.
    return _decode_reuse_bases(result.get("reuse_with")) or frozenset()


def _legacy_overlay_plan(readiness: object, request_id: str, deadline: float) -> dict[str, object] | None:
    if not isinstance(readiness, str) or len(readiness) > 32 or time.monotonic() >= deadline:
        return None
    try:
        result = runtime_answer(
            _LEGACY_OVERLAY_PLAN_FEATURE,
            _LEGACY_OVERLAY_PLAN_COMMAND,
            {"request_id": request_id, "readiness": readiness},
            output_limit=512,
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
    nothing about the directory. A deferred workspace already proved it had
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
    if isinstance(cached, _MonitoredReadiness):
        fingerprint = publisher._input_fingerprint
        if fingerprint is not None and _input_stats_show_no_overlay(publisher, candidate, fingerprint[0]):
            return cached.bases
        publisher._deferred_workspace_readiness.pop(candidate, None)
        return None
    return cached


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
            # Only a new or deferred workspace needs the overlay scans below.
            if candidate in publisher._workspace_paths and candidate not in publisher._deferred_workspace_paths:
                return False
            can_reuse_snapshot = publisher._acked or publisher._under_settled_workspace_locked(candidate)
        registration_readiness = None
        readiness: object = None
        if can_reuse_snapshot:
            if deadline is None or time.monotonic() < deadline:
                registration_readiness = _registration_readiness(candidate, registration_probe)
            readiness = registration_readiness
            if readiness is None:
                readiness = _workspace_overlay_readiness(publisher, candidate, deadline)
        with publisher._condition:
            readiness = _readiness_or_last_proven(publisher, candidate, readiness)
            covered = publisher._covered_by_ack_locked(candidate, readiness)
            if candidate in publisher._workspace_paths:
                if candidate not in publisher._deferred_workspace_paths or covered:
                    return False
                # A deferred workspace gained an overlay; it now needs its own ACK.
                _drop_deferred_locked(publisher, candidate)
                registered = False
            else:
                publisher._workspace_paths.add(candidate)
                publisher._pending_workspace_paths.add(candidate)
                # Re-read input files including this workspace's overlays.
                publisher._input_fingerprint = None
                registered = True
                if covered:
                    # The current ACK already carries this workspace's policy.
                    # A publish now would supersede the generation its hooks
                    # are presenting, so it compiles with the next publish.
                    publisher._deferred_workspace_paths.add(candidate)
                    # The registration hint predates this publisher's overlay
                    # baseline. A fresh admission probe must confirm it first.
                    if registration_readiness is None:
                        publisher._deferred_workspace_readiness[candidate] = readiness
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
            if publisher._covered_by_ack_locked(candidate, readiness):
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
                if not publisher._covered_by_ack_locked(candidate, readiness):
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
            if candidate in publisher._deferred_workspace_paths and publisher._covered_by_ack_locked(
                candidate, readiness
            ):
                cached = publisher._deferred_workspace_readiness.get(candidate)
                # A hinted registration can establish no timeout fallback until
                # the watcher has sampled both absent overlay paths.
                if (
                    observed is not None
                    and (cached is None or isinstance(cached, _MonitoredReadiness))
                    and fingerprint is not None
                    and fingerprint is publisher._input_fingerprint
                    and _input_stats_show_no_overlay(publisher, candidate, fingerprint[0])
                ):
                    publisher._deferred_workspace_readiness[candidate] = _MonitoredReadiness(readiness)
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
            if candidate not in publisher._deferred_workspace_paths or publisher._closed:
                return
            _drop_deferred_locked(publisher, candidate)
            publisher._input_fingerprint = None
            publisher._queue_pending_workspace_publish_locked()
            publisher._condition.notify_all()
        publisher._publish_event.set()

    def _covered_by_ack_locked(self, candidate: Path, readiness: object) -> bool:
        """Apply the returned reuse conditions to the current publisher state."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        if not isinstance(readiness, frozenset):
            return False
        return (_ACKNOWLEDGED_SNAPSHOT in readiness and publisher._acked and publisher._snapshot is not None) or (
            _SETTLED_ANCESTOR in readiness and publisher._under_settled_workspace_locked(candidate)
        )

    def _under_settled_workspace_locked(self, candidate: Path) -> bool:
        publisher = cast("NativePolicySnapshotPublisher", self)
        settled = publisher._workspace_paths - publisher._pending_workspace_paths
        return any(candidate != parent and candidate.is_relative_to(parent) for parent in settled)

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
