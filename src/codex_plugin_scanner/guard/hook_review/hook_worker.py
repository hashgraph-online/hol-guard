"""Daemon-resident hook worker for fast hook review.

This worker avoids Python startup/import cost and avoids calling the
CLI path for normal daemon hooks. It builds a ``HookReviewRequest``
from the HTTP payload and calls the configured local decision backend.

Security:
- Never lets unreviewed tool output reach the model.
- Never falls back to legacy CLI after a worker exception for a
  request that supplied only ``guard_source_ref`` without full output.
- Never calls ``run_guard_command()``.
- Native PostToolUse is decided by Rust for ``auto``/``force``. When review
  cannot complete, PostToolUse continues; protected PreToolUse pauses unless
  acknowledged recording-only mode applies. Explicit ``off`` is a fail-safe
  disablement with no Python semantic fallback.
- Supported generic PreToolUse is decided by Rust. Native failure denies
  protected actions without acknowledged recording-only mode authority.
  Explicit off/shadow have no production semantic fallback. Native block
  results stay mechanical. A command-policy authority block includes a local
  repair link and does not rebuild protection from the hook. The current
  action stays denied, and this worker never calls the CLI.
  Native review pauses the tool and queues an approval-center request; it
  never escapes to the Python semantic CLI path.
"""

from __future__ import annotations

import os
import time
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast, final

from ..codex_hook_launch_runtime import hook_processes_contained
from ..config import load_guard_config
from ..hook_execution_environment import HOOK_EXECUTION_ENVIRONMENT_KEY
from ..native_codex_binding_capture import CodexBindingCaptureWriter
from ..native_hook_adapter import hook_adapter_memo
from ..native_hook_availability import native_worker_event_route
from ..native_hook_edge import review_raw_hook_native
from ..native_policy_snapshot import get_native_policy_snapshot_publisher
from ..native_policy_snapshot_acked import acked_snapshot_binding_for_store as acked_snapshot_binding_for_store
from ..native_policy_snapshot_constants import _PUBLISH_TIMEOUT_SECONDS, TRANSIENT_PUBLICATION_ERRORS
from ..native_post_tool_evidence import PostToolEvidenceAttempt
from ..native_runtime import NativeRuntimeStatus, native_runtime_status
from ..native_runtime_status_share import share_verified_runtime_status
from ..resident_evidence_dispatch import ResidentEvidenceDispatch, run_resident_evidence
from ..runtime.extension_control_runtime import current_extension_control_binding_digest
from .hook_worker_native import HookWorkerNativeMixin
from .hook_worker_readiness import prepare_workspace_policy, workspace_readiness_facts
from .hook_worker_unavailable import legacy_worker_route, unavailable_event_response

if TYPE_CHECKING:
    from typing import TypedDict

    from ..config import GuardConfig
    from ..resident_evidence_drain import ResidentEvidenceDrain
    from ..store import GuardStore

    class _NativeReviewOptions(TypedDict, total=False):
        post_tool_evidence: PostToolEvidenceAttempt
        request_id: str


class CommandActivityWriter(Protocol):
    def submit_post_tool_activity(
        self,
        *,
        harness: str,
        event: str,
        payload: Mapping[str, object],
    ) -> bool: ...


# Startup priming keeps the publish bound so a slow first publication never
# delays worker construction. Requests that arrive during a resident restart
# wait on the readiness bound instead, which needs a wider window everywhere:
# republication is slower on macOS and Windows, and Linux CI runners under
# parallel shard load miss the publish bound too.
_NATIVE_POLICY_STARTUP_READY_TIMEOUT_SECONDS = _PUBLISH_TIMEOUT_SECONDS
_NATIVE_POLICY_READY_TIMEOUT_SECONDS = 25.0
# Session setup uses this bounded window before any timed runtime hook starts.
WORKSPACE_POLICY_READINESS_TIMEOUT_SECONDS = _NATIVE_POLICY_READY_TIMEOUT_SECONDS
# The publisher retries these on its own: another writer re-committed the
# command-control authority, or a late renewal let the snapshot expire. A hook
# waits for that fresh ACK within its deadline instead of failing at once.
_TRANSIENT_RESIDENT_PUBLICATION_ERRORS = TRANSIENT_PUBLICATION_ERRORS | {"native_policy_snapshot_expired"}
# Notification fallback remains a bounded compatibility response while the
# Rust direct lane cannot observe a Python-side storage fault injected by the
# daemon tests. Permission and Stop lifecycle decisions are Rust-owned.


@final
class HookWorker(HookWorkerNativeMixin):
    """Resident hook review worker for the daemon."""

    def __init__(
        self,
        *,
        store: GuardStore,
        workspace: Path | None = None,
        home_dir: Path | None = None,
        activity_writer: CommandActivityWriter | None = None,
        evidence_dispatch: ResidentEvidenceDispatch | None = None,
        capture_writer: CodexBindingCaptureWriter | None = None,
        wait_for_native_policy: bool = True,
        publish_native_policy: bool = True,
        start_native_policy: bool = True,
        daemon_origin: bool = False,
    ):
        self.store = store
        # Only workers the daemon owns mark their direct requests as daemon
        # answers; a CLI hook's own worker must not be counted under them.
        self.daemon_origin = daemon_origin
        self.guard_home = store.guard_home
        self.activity_writer = activity_writer
        # Without one, evidence is recorded on the thread that answered the
        # hook, exactly as it was before the dispatch existed.
        self.evidence_dispatch = evidence_dispatch
        self.capture_writer = capture_writer
        self._publish_native_policy = publish_native_policy
        self._last_native_decision_receipt: dict[str, object] | None = None
        from ..route_metrics import RouteMetricsRecorder

        self.metrics = RouteMetricsRecorder()
        self.policy_snapshot_publisher = get_native_policy_snapshot_publisher(self.store)
        # Resolve harness modules before a managed hook request starts
        # its deadline. This lookup grants no authority; native policy
        # readiness remains the enforcement barrier.
        from ..native_harness_ops import list_harnesses

        _ = list_harnesses()
        self._owns_policy_snapshot_publisher = publish_native_policy
        self._direct_evidence_drain: ResidentEvidenceDrain | None = None
        if start_native_policy:
            self.start_native_policy_publication(home_dir=home_dir, workspace=workspace)
        if wait_for_native_policy and start_native_policy:
            wait_until_ready = getattr(self.policy_snapshot_publisher, "wait_until_ready", None)
            if callable(wait_until_ready):
                _ = wait_until_ready(time.monotonic() + _NATIVE_POLICY_STARTUP_READY_TIMEOUT_SECONDS)

    def start_native_policy_publication(self, *, home_dir: Path | None = None, workspace: Path | None = None) -> None:
        """Starts publishing native policy, with its direct-lane lease and evidence drain.

        A worker built with ``start_native_policy=False`` publishes nothing
        until this runs, so its owner can build it early and start it once
        publishing is safe.
        """

        if not self._owns_policy_snapshot_publisher:
            return
        bind_daemon_home = getattr(self.policy_snapshot_publisher, "bind_direct_lane_daemon_home", None)
        if home_dir is not None and callable(bind_daemon_home):
            bind_daemon_home(home_dir)
        if workspace is not None:
            self.policy_snapshot_publisher.register_workspace(workspace)
        self._start_direct_evidence_drain()
        self.policy_snapshot_publisher.start()

    def _load_config(self, guard_home: Path, workspace: Path | None) -> GuardConfig:
        return load_guard_config(guard_home, workspace=workspace)

    def _review_raw_hook_native(
        self,
        *,
        payload: dict[str, object],
        harness: str,
        event: str,
        guard_home: Path,
        home_dir: Path,
        cwd: Path | None,
        source_ref_external_allowed: bool,
        observe_mode: bool,
        deadline: float | None,
        policy_snapshot: Mapping[str, object] | None = None,
        request_id: str | None = None,
        local_cli_rules: bool = False,
        observe_local_cli: bool = False,
        record_receipt: bool = False,
        record_activity: bool = False,
        record_pre_tool_activity: bool = False,
        post_tool_evidence: PostToolEvidenceAttempt | None = None,
        structured_output_config: Mapping[str, object] | None = None,
        containment_sink: bool = False,
    ) -> dict[str, object] | None:
        runtime_status = self._native_runtime_status()
        store_path = getattr(self.store, "path", None)
        options: _NativeReviewOptions = {}
        if post_tool_evidence is not None:
            options["post_tool_evidence"] = post_tool_evidence
        if request_id is not None:
            options["request_id"] = request_id
        return review_raw_hook_native(
            payload=payload,
            harness=harness,
            event=event,
            guard_home=guard_home,
            home_dir=home_dir,
            cwd=cwd,
            source_ref_external_allowed=source_ref_external_allowed,
            observe_mode=observe_mode,
            deadline=deadline,
            policy_snapshot=policy_snapshot,
            runtime_status=runtime_status,
            observe_local_cli=observe_local_cli,
            record_receipt=record_receipt,
            record_activity=record_activity,
            record_pre_tool_activity=record_pre_tool_activity,
            **options,
            # The edge settles the daemon's custom extension rules and proves a
            # review's evidence; a launch resolves against the daemon's home and
            # environment.
            local_cli_rules=(
                {
                    "store_path": str(store_path),
                    "user_home": str(Path.home()),
                    "env": dict(os.environ),
                    "exact_action_control_digest": current_extension_control_binding_digest(),
                }
                if local_cli_rules and isinstance(store_path, Path)
                else None
            ),
            structured_output_config=structured_output_config,
            containment_sink=containment_sink,
        )

    def _native_runtime_status(self) -> NativeRuntimeStatus:
        current_runtime_status = getattr(self.policy_snapshot_publisher, "current_runtime_status", None)
        if callable(current_runtime_status):
            status = current_runtime_status()
            if status is not None:
                verified = cast(NativeRuntimeStatus, status)
                share_verified_runtime_status(verified)
                return verified
        return native_runtime_status()

    def close(self, *, deadline_monotonic: float | None = None) -> bool:
        """Stop the publisher only when this worker started publication."""

        return self.close_contained(deadline_monotonic=deadline_monotonic)

    def _start_direct_evidence_drain(self) -> None:
        # Native MCP relays queue their evidence in the resident even when the
        # worker has no command-activity writer. Keep the drain bound so the
        # direct lane can advertise that those records are being consumed.
        enable = getattr(self.policy_snapshot_publisher, "enable_direct_evidence_drain", None)
        if not callable(enable):
            return
        from ..resident_evidence_drain import ResidentEvidenceDrain

        self._direct_evidence_drain = ResidentEvidenceDrain(self)
        if callable(getattr(self.activity_writer, "recover_drain_store_fatal", None)):
            enable(True, native_consumer=True)
        else:
            enable(True)
        self._direct_evidence_drain.start()

    def _stop_direct_evidence_drain(self, *, deadline_monotonic: float | None = None) -> bool:
        drain = self._direct_evidence_drain
        if drain is None:
            return True
        # Close the lane first, then collect what the resident already queued.
        quiesce = getattr(self.policy_snapshot_publisher, "quiesce_direct_evidence", None)
        if callable(quiesce):
            deadline = time.monotonic() + 1.0
            if deadline_monotonic is not None:
                deadline = min(deadline, deadline_monotonic)
            stopped = quiesce(drain.stop, deadline_monotonic=deadline)
        else:
            enable = getattr(self.policy_snapshot_publisher, "enable_direct_evidence_drain", None)
            if callable(enable):
                with suppress(Exception):
                    enable(False)
            stopped = (
                drain.stop()
                if deadline_monotonic is None
                else drain.stop(timeout_seconds=min(1.0, max(0.0, deadline_monotonic - time.monotonic())))
            )
        if stopped is not True:
            return False
        self._direct_evidence_drain = None
        return True

    def close_contained(self, *, deadline_monotonic: float | None = None) -> bool:
        """Confirm this worker's publisher has stopped before releasing ownership."""

        if not self._stop_direct_evidence_drain(deadline_monotonic=deadline_monotonic):
            return False
        if self._owns_policy_snapshot_publisher:
            close_contained = getattr(self.policy_snapshot_publisher, "close_contained", None)
            if not callable(close_contained):
                close_contained = self.policy_snapshot_publisher.close
            closed = (
                close_contained()
                if deadline_monotonic is None
                else close_contained(deadline_monotonic=deadline_monotonic)
            )
            if closed is False:
                return False
        # A helper the publisher cancelled may sit in quarantine after a failed
        # kill or cleanup; keep ownership until every quarantined helper is reaped.
        return hook_processes_contained(deadline_monotonic=deadline_monotonic)

    def prepare_workspace_policy(
        self, workspace: Path | None = None, *, deadline: float | None = None, for_readiness: bool = False
    ) -> dict[str, object] | None:
        return prepare_workspace_policy(
            self, workspace, deadline=deadline, now=time.monotonic(), for_readiness=for_readiness
        )

    def workspace_readiness_facts(self, workspace: Path, *, deadline: float, include_proof: bool) -> dict[str, object]:
        return workspace_readiness_facts(
            self, workspace, deadline=deadline, now=time.monotonic(), include_proof=include_proof
        )

    def _native_policy_snapshot(
        self,
        workspace: Path | None = None,
        *,
        deadline: float | None = None,
    ) -> dict[str, object] | None:
        """Return only the last resident-ACKed snapshot for native hooks."""

        return self.prepare_workspace_policy(workspace, deadline=deadline)

    def review_http_payload(
        self,
        *,
        payload: dict[str, object],
        params: Mapping[str, list[str]] | None = None,
        default_harness: str,
        runtime_harness: str | None = None,
        home_dir: Path,
        guard_home: Path,
        workspace: Path | None,
        deadline: float | None = None,
        event_name: str | None = None,
        worker_route: str | None = None,
        claim_saved_approval: bool = True,
        claimed_saved_allow_hash: str | None = None,
        claimed_approval_request_id: str | None = None,
        workspace_policy_observed: bool = False,
    ) -> dict[str, object]:
        """Review a hook HTTP payload and return harness JSON.

        The native runtime is required. When it is unavailable or returns no
        result, protected PreToolUse requests deny. Acknowledged Watch and
        PostToolUse continue without claiming evaluated protection. Local
        inspection needs the same trusted decision boundary.

        Native external source-reference permission uses the route identity
        in ``default_harness``.
        When the daemon reports successful preparation, this worker still
        reads the publisher's current acknowledged binding before review.
        """
        # Keep caller metadata intact across the resident boundary. The outer
        # hook bridge stamps this field; a direct daemon caller has no trusted
        # caller context and must not be replaced with the daemon environment.
        payload = dict(payload)
        payload.setdefault(HOOK_EXECUTION_ENVIRONMENT_KEY, None)
        self._last_native_decision_receipt = None
        if runtime_harness is None and params:
            runtime_harness = self._runtime_harness(params)
        harness = runtime_harness or default_harness
        # Direct library callers may omit the daemon's Rust route. Project it
        # alongside the event so that they use the same routing rules.
        if worker_route is None:
            event_name, worker_route = native_worker_event_route(
                payload, harness=harness, event_name=event_name, guard_home=guard_home, deadline=deadline
            )
        event_name = event_name or self._hook_event_name(payload, deadline)
        if event_name is None and harness.strip().lower().replace("_", "-") == "claude-code":
            candidate = payload.get("hook_event_name")
            if isinstance(candidate, str) and candidate in {"PermissionRequest", "Stop", "Notification", "PostToolUse"}:
                event_name = candidate
        if event_name is None:
            return unavailable_event_response(
                self,
                payload=payload,
                harness=harness,
                guard_home=guard_home,
                workspace=workspace,
                deadline=deadline,
            )
        worker_route = worker_route if worker_route is not None else legacy_worker_route(harness, event_name, payload)
        lifecycle_settlement_attempted = False
        if worker_route == "claude_question":
            # The Rust resident owns the settlement transaction. Ask it before
            # the normal review fence so a question can settle even when no
            # direct policy snapshot is currently leased.
            from ..native_hook_direct import native_hook_direct

            settled = native_hook_direct(
                harness=harness,
                guard_home=guard_home,
                payload=payload,
                workspace=workspace,
                home_dir=home_dir,
                deadline=deadline,
                lifecycle_only=True,
            )
            if isinstance(settled, Mapping) and settled.get("harness_response") == {}:
                return {}
            if isinstance(settled, Mapping) and settled.get("outcome") == "defer":
                lifecycle_settlement_attempted = True
        if worker_route == "permission_passthrough":
            # Rust owns the permission passthrough when its direct lane is
            # available. The fixed response below remains only as the
            # bounded outage adapter when the resident cannot answer.
            from ..native_hook_direct import native_hook_direct

            settled = native_hook_direct(
                harness=harness,
                guard_home=guard_home,
                payload=payload,
                workspace=workspace,
                home_dir=home_dir,
                deadline=deadline,
                lifecycle_only=True,
            )
            if isinstance(settled, Mapping):
                rendered = settled.get("harness_response")
                if isinstance(rendered, Mapping):
                    return {str(key): value for key, value in rendered.items()}
            # These harnesses ask this only for a call their PreToolUse hook
            # already sent to Guard. A deny here would refuse every approval
            # the harness asks for, so the decision stays with the harness's
            # own approval prompt.
            return {"hookSpecificOutput": {"hookEventName": event_name}}
        if worker_route == "cursor_pretool":
            from ..native_hook_render import native_cursor_shell_route

            routed = native_cursor_shell_route(
                payload,
                home_dir=home_dir,
                guard_home=guard_home,
                workspace=workspace,
                binding=lambda: self._native_policy_snapshot(workspace, deadline=deadline),
                deadline=deadline,
            )
            if routed is not None:
                return routed
        # Send even unknown or malformed event labels to Rust. The edge
        # returns no semantic result for unsupported events, which this
        # method turns into a deterministic deny/fail-safe response.
        # The concrete worker supplies the mixin host protocol, so bind
        # these methods through the worker rather than the mixin class.
        with hook_adapter_memo(guard_home):
            return self._review_native_edge(
                payload=payload,
                harness=harness,
                event_name=event_name,
                default_harness=default_harness,
                guard_home=guard_home,
                home_dir=home_dir,
                workspace=workspace,
                deadline=deadline,
                claimed_saved_allow_hash=claimed_saved_allow_hash,
                claimed_approval_request_id=claimed_approval_request_id,
                claim_saved_approval=claim_saved_approval and not lifecycle_settlement_attempted,
                workspace_policy_observed=workspace_policy_observed,
            )

    def _record_post_tool_activity(
        self,
        *,
        harness: str,
        event: str,
        payload: Mapping[str, object],
    ) -> None:
        # A worker built without the resident writer (a qualification probe,
        # a bound Bash sink) never answers a post-tool call it should record.
        writer = self.activity_writer
        if writer is None:
            return

        # Keep the writer round trip out of the hook's decision budget.
        def record() -> None:
            _ = writer.submit_post_tool_activity(harness=harness, event=event, payload=payload)

        run_resident_evidence(self, record)

    def _runtime_harness(self, params: Mapping[str, list[str]]) -> str | None:
        values = params.get("runtime-harness", [])
        if values and isinstance(values[-1], str) and values[-1].strip():
            return values[-1].strip()
        return None

    def _hook_event_name(self, payload: Mapping[str, object], deadline: float | None = None) -> str | None:
        from ..native_hook_render import canonical_hook_event_name

        return canonical_hook_event_name(payload, guard_home=self.store.guard_home, deadline=deadline, for_worker=True)


__all__ = [
    "HookWorker",
]
