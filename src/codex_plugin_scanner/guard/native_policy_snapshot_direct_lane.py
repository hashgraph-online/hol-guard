"""Publisher half of the direct resident hook lane.

A hook that reaches the resident without passing through this daemon still
needs the publisher's ACK. Each push carries the state its snapshot was
compiled against (settled workspaces and watched non-database input stats),
and the publisher mirrors its ``_acked`` barrier into a short-lease ACK file
that the resident checks before answering directly. Withdrawing the barrier
unlinks the file; a crashed daemon stops renewing the lease. Anything the
resident cannot prove makes the hook take the daemon path instead.

Every publisher for a Guard home shares the one file, and short-lived request
and hook processes run publishers of their own beside the daemon's. A
publisher therefore withdraws only the ACK it wrote itself. A new publisher
removes an ACK only when the process that wrote it no longer holds the lock
named for its generation, which the kernel releases when that process exits.
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from pathlib import Path

from .contracts.evidence import EVIDENCE_DELIVERY
from .native_hook_availability import projected_route, projected_value
from .native_policy_publisher_transitions import LANE_REVISION, OBSERVATIONS, project_optional_fields
from .native_policy_snapshot_codec import bounded_arguments, bounded_base64, bounded_text, bounded_text_map
from .native_policy_snapshot_constants import NATIVE_RUNTIME_STATE_DIRECTORY
from .native_policy_snapshot_direct_lane_owner import (
    AckTarget,
    WorkspaceReadinessLease,
    hold_native_liveness,
    retire_posix_ack_natively,
    stage_workspace_readiness,
    write_posix_ack_natively,
)
from .native_policy_snapshot_direct_lane_windows import (
    WindowsAckPublication,
    WindowsAckReclaim,
    prune_windows_ack,
    windows_lane_peer,
)
from .native_policy_snapshot_lane_turn import LaneTurn

DIRECT_LANE_ACK_DIRECTORY = "direct-lane"
DIRECT_LANE_ACK_FILE_NAME = "ack.json"
DIRECT_LANE_ACK_SCHEMA = "guard-direct-lane-ack.v1"
DIRECT_LANE_ACK_LEASE_MS = 45_000
# Renew once a third of the lease has elapsed so slow polls under load cannot lapse it.
DIRECT_LANE_ACK_RENEW_REMAINING_MS = 30_000

# Serializes each barrier value change with its file operation, so a renewal
# can never resurrect an ACK that a concurrent withdrawal just unlinked.
_ACK_LOCK = threading.Lock()
# Further writes of one publication's ACK before the publisher's next poll.
_ACK_RETRIES = 2
# The final evidence drain needs the last consumer even while native ACK
# withdrawal is doing I/O. Writers keep ACK ordering (ACK lock first); only
# the brief metadata access is shared with readers, never the file operation.
_EVIDENCE_CONSUMER_LOCK = threading.Lock()
DIRECT_LANE_OBSERVATIONS_FEATURE = "native-policy-snapshot-direct-lane-observations-v1"
LANE_BINDING_FEATURE = "native-policy-direct-lane-binding-v3"


def with_direct_hook_state(
    binding: Mapping[str, object] | None,
    *,
    features: Collection[str] = (),
    home_dir: str,
    harness_postures: Mapping[str, str],
    local_cli_block_rules: bool,
    evidence_drain: bool,
    contained_sink_command: Sequence[str] | None = None,
    integrity_key: tuple[bytes, str] | None = None,
    connector_setup_notice: bool = False,
    resident_activity: bool = False,
) -> dict[str, object] | None:
    """Frame host observations once for native selection, including on older publishers."""
    if binding is None:
        return None
    flags = {
        "local_cli_block_rules": local_cli_block_rules,
        "evidence_drain": evidence_drain,
        "connector_setup_notice": connector_setup_notice,
        "resident_activity": resident_activity,
    }
    limits = OBSERVATIONS["limits"]
    replaced = binding.keys() & set(OBSERVATIONS["fields"])
    bound = {k: v for k, v in binding.items() if k not in replaced and k not in flags}
    bound.update({k: flags[k] for k in OBSERVATIONS["required_flags"]})
    for name, tree in OBSERVATIONS["optional_flags"].items():
        value = projected_value(tree, flags, {})
        if value is not None:
            bound[name] = value
    bound["home_dir"] = bounded_text(home_dir, limits["path_bytes"])
    bound["harness_postures"] = bounded_text_map(harness_postures, limits["postures"], limits["harness_bytes"])
    if contained_sink_command is not None:
        bound["contained_sink_command"] = bounded_arguments(
            contained_sink_command, limits["sink_args"], limits["argument_bytes"]
        )
    if integrity_key is not None:
        key, identifier = OBSERVATIONS["key_pair"]
        bound[key] = bounded_base64(integrity_key[0], limits["raw_key_bytes"])
        bound[identifier] = bounded_text(integrity_key[1], limits["key_id_bytes"])
    context = {"$replaced": bool(replaced), "$supported": set(features).issuperset(OBSERVATIONS["requires"])}
    route = projected_route(OBSERVATIONS["projection"], {}, context)
    return bound if route == "inline" else project_optional_fields(bound)


def direct_lane_binding(
    observations: Mapping[str, object], *, saved: Mapping[str, object] | None = None
) -> dict[str, object] | None:
    """Ask the packaged normalizer for the wire format older residents need."""

    from .mdm.runtime_request import runtime_answer
    from .native_policy_snapshot_direct_lane_saved import saved_metadata

    schema = "guard-policy-direct-lane-binding.v3"
    answer = runtime_answer(
        LANE_BINDING_FEATURE,
        "policy-publisher-transitions",
        {"schema": schema, "observations": observations, "saved": saved_metadata(saved or {})},
        timeout_seconds=2.0,
        output_limit=16 * 1024 * 1024,
        bounded_input=True,
        allow_bundled_helper=True,
    )
    if answer is None or answer.get("schema") != schema:
        return None
    binding = answer.get("binding")
    if not isinstance(binding, dict) or not binding.keys() <= observations.keys():
        return None
    if not isinstance(binding.get("inputs"), list) or not isinstance(binding.get("workspaces"), list):
        return None
    result: dict[str, object] = dict(binding)
    if saved:
        fields = answer.get("saved_fields")
        if not isinstance(fields, list) or any(not isinstance(key, str) or key not in saved for key in fields):
            return None
        result.update({key: saved[key] for key in fields})
    return result


def direct_lane_observations(
    *,
    inputs: Iterable[tuple[str, tuple[int, int, int, int] | None]],
    workspaces: Iterable[Path],
) -> dict[str, object]:
    """Encode observed values without deciding which paths bind the lane."""

    def utf8_path(path: str) -> str:
        # An unencodable input makes the lane unusable. An unencodable
        # workspace is simply unknown, just like any other unsupported path.
        try:
            path.encode("utf-8")
        except UnicodeEncodeError:
            return ""
        return path

    return {
        "inputs": [
            {
                "path": utf8_path(path),
                "stat": None
                if identity is None
                else dict(zip(("mtime_ns", "size", "ino", "ctime_ns"), identity, strict=True)),
            }
            for path, identity in inputs
        ],
        "workspaces": [utf8_path(str(path)) for path in workspaces],
    }


def daemon_home_dir() -> str:
    """The home directory a daemon started without an explicit one resolves."""

    try:
        return str(Path.home().expanduser().resolve(strict=False))
    except (OSError, RuntimeError):
        return ""


def local_cli_block_rules_present(store: object) -> bool:
    """Whether the daemon would check custom command-line block rules.

    Mirrors the daemon probe: no probe means no rules, and a failed probe
    counts as rules present.
    """

    probe = getattr(store, "has_local_cli_block_rules", None)
    if not callable(probe):
        return False
    try:
        return bool(probe())
    except Exception:
        return True


def contained_sink_command() -> tuple[str, ...] | None:
    """The sink command prefix the resident routes sandbox requirements to."""

    from .native_caller import contained_sink_command_prefix

    try:
        return contained_sink_command_prefix()
    except (OSError, RuntimeError, ValueError):
        return None


def direct_lane_integrity_key(store: object) -> tuple[bytes, str] | None:
    """The policy-integrity key the resident answers permission notices and
    saved exact-action decisions with.

    The key is read, never created: without one there is no notice or saved
    decision to verify.
    """

    material = getattr(store, "_policy_integrity_secret_material", None)
    if not callable(material):
        return None
    try:
        loaded = material(create=False)
    except (OSError, RuntimeError, ValueError):
        return None
    if not isinstance(loaded, tuple) or len(loaded) != 2:
        return None
    key, key_id = loaded
    if not isinstance(key, bytes) or not key or not isinstance(key_id, str) or not key_id:
        return None
    return key, key_id


class NativePolicySnapshotDirectLaneAck:
    """Mirror the publisher's ACK barrier into the resident's direct-lane ACK file."""

    guard_home: Path  # pyright: ignore[reportUninitializedInstanceVariable]
    _acked_value: bool = False
    _direct_lane_ack_target: AckTarget | None = None
    # The ACK this publisher last wrote. Only that one is ever withdrawn.
    _direct_lane_written_target: AckTarget | None = None
    _windows_ack: WindowsAckPublication | None = None
    _windows_ack_features: frozenset[str] = frozenset()
    _windows_ack_reclaim: WindowsAckReclaim | None = None
    _windows_lane_turn: LaneTurn | None = None
    _evidence_quiesce_requested = False
    # A shared lock held while this publisher keeps an ACK, so a new
    # publisher can tell a live peer's ACK from one a dead process left.
    _direct_lane_liveness_fd: int | None = None
    _direct_lane_liveness_generation: int | None = None
    _workspace_readiness_lease: WorkspaceReadinessLease | None = None
    _direct_lane_lease_expires_at_ms: int = 0
    # The custom command-line rule revision the open lane was bound against.
    _direct_lane_local_cli_revision: int | None = None
    # Set while the daemon drains direct-answer evidence from the resident.
    _direct_evidence_drain_enabled: bool = False
    _native_evidence_consumer_enabled: bool = False
    # The open ACK was published for a resident that queues evidence.
    _direct_lane_evidence_bound: bool = False
    # Retained after withdrawal so shutdown can name the exact former owner.
    _direct_evidence_consumer: tuple[int, str] | None = None
    _direct_evidence_consumer_attempt: tuple[str, int | None] | None = None
    # The home the serving daemon gives a hook that names none.
    _direct_lane_daemon_home: str | None = None
    # The approval center origin and working directory the open lane bound.
    _direct_lane_review_facts: tuple[object, object] | None = None
    # The managed-policy view the open lane bound for Oh My Pi output mediation.
    _direct_lane_structured_output: dict[str, object] | None = None

    def bind_direct_lane_daemon_home(self, home_dir: Path) -> None:
        """Record the home the serving daemon gives a hook that names none."""

        try:
            home = str(home_dir.expanduser().resolve(strict=False))
        except (OSError, RuntimeError):
            home = ""
        if home == self._direct_lane_daemon_home:
            return
        self._direct_lane_daemon_home = home
        request_publish = getattr(self, "request_publish", None)
        if callable(request_publish):
            request_publish()

    def _direct_lane_home_dir(self) -> str:
        """The home the lane answers for, or empty to keep it closed.

        The daemon expands `~` with its own home but gives a hook without a
        home the one it was started with. The resident substitutes the bound
        home for both, so one that differs from the other binds none.
        """

        home = daemon_home_dir()
        started = self._direct_lane_daemon_home
        return home if started is None or started == home else ""

    @property
    def _acked(self) -> bool:
        return self._acked_value

    @_acked.setter
    def _acked(self, value: bool) -> None:
        with _ACK_LOCK:
            self._acked_value = value
            if not value:
                self._direct_lane_ack_target = None
                self._direct_lane_lease_expires_at_ms = 0
                self._unlink_direct_lane_ack()

    def _retire_publisher_ack(self, deadline: float) -> bool:
        if not _ACK_LOCK.acquire(timeout=max(0.0, deadline - time.monotonic())):
            return False
        try:
            self._acked_value = False
            return self._close_direct_lane_ack_locked(deadline_monotonic=deadline)
        finally:
            _ACK_LOCK.release()

    def _publish_direct_lane_ack(
        self,
        snapshot: Mapping[str, object],
        *,
        evidence_drain: bool = False,
        readiness_lease: WorkspaceReadinessLease | None = None,
        consumer: tuple[int, str] | None = None,
        runtime_features: Collection[str] = (),
    ) -> bool:
        """Open the lane for the snapshot whose ACK was just committed."""

        generation = snapshot.get("generation")
        policy_digest = snapshot.get("policy_digest")
        if isinstance(generation, bool) or not isinstance(generation, int) or not isinstance(policy_digest, str):
            return False
        with _ACK_LOCK:
            self._release_workspace_readiness_lease()
            if not self._acked_value:
                return False
            # The binding was compiled while the drain was up. Writing the ACK
            # after the drain stopped would let the resident allow hooks whose
            # evidence nobody records.
            if evidence_drain and not self._direct_evidence_drain_enabled:
                return False
            if consumer is not None and not self.native_evidence_consumer_enabled(runtime_features):
                return False
            target = (generation, policy_digest)
            self._direct_lane_ack_target = (*target, consumer[1]) if consumer is not None else target
            self._direct_lane_evidence_bound = evidence_drain
            if os.name == "nt":
                self._windows_ack_features = frozenset(runtime_features)
            self._write_direct_lane_ack_locked()
            if (
                readiness_lease is not None
                and readiness_lease.confirmed
                and self._direct_lane_lease_expires_at_ms > _now_ms()
            ):
                self._workspace_readiness_lease = readiness_lease
                return True
            return False

    def _new_workspace_readiness_lease(self) -> WorkspaceReadinessLease | None:
        return stage_workspace_readiness(self._direct_lane_ack_path())

    def _release_workspace_readiness_lease(self, deadline: float | None = None) -> None:
        lease = self._workspace_readiness_lease
        self._workspace_readiness_lease = None
        if lease is not None:
            lease.close(deadline)

    def _workspace_readiness_publication(self, target: tuple[object, object]) -> str | None:
        with _ACK_LOCK:
            lease = self._workspace_readiness_lease
            written = self._direct_lane_written_target
            if (
                lease is not None
                and written is not None
                and written == self._direct_lane_ack_target
                and written[:2] == target
                and (os.name == "nt" or len(written) == 2 or written[2] == lease.publication)
                and self._direct_lane_lease_expires_at_ms > _now_ms()
            ):
                return lease.publication
        return None

    def _renew_direct_lane_ack(self) -> None:
        """Extend the lease while the barrier stays acknowledged."""

        if self._stand_down_for_windows_peer():
            return
        if self._direct_lane_ack_target is None:
            return
        # A one-shot hook's own publisher removes the shared ACK when it
        # exits. Waiting for the lease to run down would keep the lane closed
        # for seconds, longer than a routed hook waits for it to reopen.
        if (
            self._direct_lane_lease_expires_at_ms - _now_ms() > DIRECT_LANE_ACK_RENEW_REMAINING_MS
            and self._direct_lane_ack_path().exists()
        ):
            return
        with _ACK_LOCK:
            if self._direct_lane_evidence_bound and not self._direct_evidence_drain_enabled:
                self._direct_lane_ack_target = None
                self._direct_lane_lease_expires_at_ms = 0
                self._direct_lane_evidence_bound = False
                self._unlink_direct_lane_ack()
                return
            if self._acked_value:
                self._write_direct_lane_ack_locked(unless_superseded=True)
            now = time.monotonic()
            displaced = self._windows_ack_reclaim
            reclaim = displaced is not None and not displaced.held(now, self._lane_turn().busy) and displaced.due(now)
        rebind = getattr(self, "_rebind_direct_lane", None)
        if reclaim and callable(rebind):
            rebind()

    def _lane_turn(self) -> LaneTurn:
        if self._windows_lane_turn is None:
            self._windows_lane_turn = LaneTurn(self.guard_home)
        return self._windows_lane_turn

    def _finish_lane_turn(self) -> None:
        """Retry an ACK that was not written, then let the next publisher bind.

        The runtime prepares the ACK within a short deadline that a loaded
        machine can miss. Nobody else binds during this turn, so the
        publication is still current and only its ACK is written again.
        """

        turn = self._windows_lane_turn
        if turn is None or not turn.mine:
            return
        try:
            # A one-shot publisher answers one waiting hook, so it does not retry.
            for _ in range(_ACK_RETRIES if self._direct_evidence_drain_enabled else 0):
                with _ACK_LOCK:
                    reclaim = self._windows_ack_reclaim
                    if (
                        self._direct_lane_ack_target is None
                        or not self._acked_value
                        or self._direct_lane_lease_expires_at_ms > 0
                        or self._evidence_quiesce_requested
                        or (reclaim is not None and reclaim.waiting)
                    ):
                        return
                    self._write_direct_lane_ack_locked(unless_superseded=True)
        finally:
            turn.release()

    def _stand_down_for_windows_peer(self) -> bool:
        """Leave the lane to the lasting publisher that displaced this one.

        Clearing the target also stops the rechecks that would close and
        republish a lane this publisher no longer serves. Returns whether the
        renewal has nothing left to do.
        """

        if os.name != "nt" or not self._direct_evidence_drain_enabled:
            return False
        reclaim = self._windows_ack_reclaim
        if self._direct_lane_ack_target is None and (reclaim is None or not reclaim.waiting):
            return False
        peer = windows_lane_peer(self._direct_lane_ack_path())
        if peer is not None:
            if reclaim is None:
                reclaim = self._windows_ack_reclaim = WindowsAckReclaim()
            reclaim.saw_peer(peer)
        if peer is not None or (reclaim is not None and reclaim.held(time.monotonic(), self._lane_turn().busy)):
            with _ACK_LOCK:
                self._direct_lane_ack_target = None
                self._direct_lane_lease_expires_at_ms = 0
            return True
        if self._direct_lane_ack_target is not None:
            return False
        rebind = getattr(self, "_rebind_direct_lane", None)
        if callable(rebind) and reclaim is not None and reclaim.due(time.monotonic()):
            rebind()
        return True

    def _recheck_direct_lane_local_cli(self, revision: int | None) -> bool:
        """Close the lane once custom command-line rules move past the binding.

        The binding records whether any block rule existed, which only the
        daemon applies. Any later rule change sends hooks back to the daemon
        until the next publish binds the new state. Returns whether the lane
        closed, so the caller can queue that publish. An unreadable revision
        (-1) queues it too: nothing compares a closed lane again, so one
        missed read would otherwise keep it closed until the lease renews.
        """

        action = LANE_REVISION[
            self._direct_lane_ack_target is not None,
            revision == self._direct_lane_local_cli_revision,
            isinstance(revision, int),
        ]
        if action != "retain":
            self._close_direct_lane_ack()
        return action == "rebind"

    def _close_direct_lane_ack(self) -> None:
        """Stop direct hooks without withdrawing the daemon's own ACK."""

        with _ACK_LOCK:
            self._close_direct_lane_ack_locked()

    def _close_direct_lane_ack_locked(self, *, deadline_monotonic: float | None = None) -> bool:
        self._direct_lane_ack_target = None
        self._direct_lane_lease_expires_at_ms = 0
        self._direct_lane_evidence_bound = False
        return self._unlink_direct_lane_ack(deadline_monotonic=deadline_monotonic)

    def _quiesce_windows_evidence_ack(self, *, deadline_monotonic: float) -> bool:
        remaining = max(0.0, deadline_monotonic - time.monotonic())
        if not _ACK_LOCK.acquire(timeout=remaining):
            return False
        try:
            self._direct_evidence_drain_enabled = False
            self._native_evidence_consumer_enabled = False
            return self._close_direct_lane_ack_locked(deadline_monotonic=deadline_monotonic)
        finally:
            _ACK_LOCK.release()

    def enable_direct_evidence_drain(self, enabled: bool, *, native_consumer: bool = False) -> None:
        """Advertise the evidence drain in the next binding, or stop direct hooks."""

        with _ACK_LOCK:
            self._direct_evidence_drain_enabled = enabled
            self._native_evidence_consumer_enabled = enabled and native_consumer
            target = self._direct_lane_ack_target
            withdraw_consumer = target is not None and len(target) == 3 and not native_consumer
        if not enabled or withdraw_consumer:
            self._close_direct_lane_ack()

    def direct_evidence_bound(self) -> bool:
        """Whether the next push may bind the drain."""

        return self._direct_evidence_drain_enabled

    def native_evidence_consumer_enabled(self, runtime_features: Collection[str] = ()) -> bool:
        """Whether the active drain can recover a fatal from a native-owned queue."""

        return self._direct_evidence_drain_enabled and (
            self._native_evidence_consumer_enabled
            or frozenset(runtime_features).issuperset(EVIDENCE_DELIVERY["publication"]["recovery"])
        )

    def direct_evidence_consumer(self) -> tuple[int, str] | None:
        """Return the latest accepted native consumer, including after withdrawal."""

        with _EVIDENCE_CONSUMER_LOCK:
            return self._direct_evidence_consumer

    def _record_direct_evidence_consumer(self, consumer: tuple[int, str] | None) -> None:
        with _ACK_LOCK, _EVIDENCE_CONSUMER_LOCK:
            self._direct_evidence_consumer = consumer
            self._direct_evidence_consumer_attempt = None

    def direct_evidence_consumer_attempt(self) -> tuple[str, int | None] | None:
        """Return the submitted consumer whose admission still needs confirmation."""

        with _EVIDENCE_CONSUMER_LOCK:
            return self._direct_evidence_consumer_attempt

    def _record_direct_evidence_consumer_attempt(
        self, publication: str | None, *, resident_generation: int | None
    ) -> None:
        with _ACK_LOCK, _EVIDENCE_CONSUMER_LOCK:
            if publication is not None:
                self._direct_evidence_consumer_attempt = (publication, resident_generation)
            elif self._direct_evidence_consumer_attempt is None and self._direct_evidence_consumer is not None:
                generation, previous = self._direct_evidence_consumer
                self._direct_evidence_consumer_attempt = (previous, generation)

    def direct_hook_transport(self) -> tuple[Path, Callable[..., bytes | None]] | None:
        """Skip optional hook RPCs when this publisher cannot bind a home.

        This is only an eligibility check. Rust still validates the complete
        binding and may defer; evidence draining does not require this home.
        """
        if not self._direct_lane_home_dir():
            return None
        return self.direct_evidence_transport()

    def direct_evidence_transport(self) -> tuple[Path, Callable[..., bytes | None]] | None:
        """The resident executable and client the evidence drain uses."""

        status = getattr(self, "_last_runtime_status", None)
        identity = getattr(status, "identity", None)
        path = getattr(identity, "path", None)
        if path is None:
            return None
        client = getattr(self, "_client_request", None)
        if client is None:
            from .native_resident_client import native_resident_client_ready, native_resident_client_request_if_idle

            # The drain polls every 250 ms with a short deadline. A cold start
            # that misses it is aborted and still spends a restart, so a
            # Windows resident that starts slower than the poll deadline trips
            # the restart circuit before the daemon is up. Leave starting the
            # client to callers that budget for a spawn. Readiness is only an
            # optimization; the callable must atomically lease an idle stream.
            # Resident recovery behind a live Rust client remains Rust-owned.
            if not native_resident_client_ready(Path(path), self.guard_home):
                return None
            client = native_resident_client_request_if_idle
        return Path(path), client

    def _direct_lane_ack_path(self) -> Path:
        return self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / DIRECT_LANE_ACK_DIRECTORY / DIRECT_LANE_ACK_FILE_NAME

    def _unlink_direct_lane_ack(self, *, deadline_monotonic: float | None = None) -> bool:
        """Confirm withdrawal of this publisher's ACK, leaving a peer's in place.

        Request and hook processes build publishers that share the daemon's
        ACK path. One that withdrew whatever file it found would close the
        lane under every harness each time such a process started or exited,
        until the daemon's next poll wrote its ACK again.
        """

        owned = self._direct_lane_written_target
        windows_ack = self._windows_ack
        windows_publication: str | None = None
        previous_publication: str | None = None
        if os.name == "nt":
            # The resident may now own the submitted publication even if
            # Python never received its receipt and only wrote the older ACK.
            # Caller holds ACK ownership; writers also take the ACK lock.
            attempted = self._direct_evidence_consumer_attempt
            accepted = self._direct_evidence_consumer
            if attempted is not None:
                windows_publication = attempted[0]
                if accepted is not None and accepted[1] != windows_publication:
                    previous_publication = accepted[1]
            elif accepted is not None:
                windows_publication = accepted[1]
        self._direct_lane_written_target = None
        self._windows_ack = None
        self._release_workspace_readiness_lease(deadline_monotonic)
        if owned is None and windows_ack is None and windows_publication is None:
            self._release_direct_lane_liveness()
            return True
        path = self._direct_lane_ack_path()
        try:
            if os.name == "nt":
                if windows_ack is None and windows_publication is not None:
                    windows_ack = WindowsAckPublication()
                if windows_ack is not None:
                    target = (owned[0], owned[1]) if owned is not None else None
                    windows_ack.withdraw(
                        self.guard_home,
                        path,
                        target,
                        publication=windows_publication,
                        previous_publication=previous_publication,
                        deadline_monotonic=deadline_monotonic,
                    )
                return True
            if (
                owned is not None
                and retire_posix_ack_natively(self.guard_home, target=owned, deadline=deadline_monotonic) is not True
            ):
                raise OSError("native POSIX ACK withdrawal was not confirmed")
        except (OSError, RuntimeError) as error:
            if isinstance(error, FileNotFoundError) and windows_publication is None:
                return True
            # A failed Windows binding or delete raises NativePolicySnapshotError.
            # The lease still bounds how long the resident can trust it.
            self._direct_lane_lease_expires_at_ms = 0
            if owned is not None and os.name != "nt":
                # Keep the ownership proof until a retry can verify the file
                # is gone or belongs to a peer.
                self._direct_lane_written_target = owned
            if windows_ack is not None:
                self._direct_lane_written_target = owned
                self._windows_ack = windows_ack
            return False
        finally:
            if self._direct_lane_written_target is None:
                self._release_direct_lane_liveness()
        return True

    def _withdraw_abandoned_direct_lane_ack(self) -> None:
        """Remove an ACK whose publisher is gone, never a live peer's.

        A publisher holds a lock named for its ACK's generation while it keeps
        that ACK, and the kernel drops it when the process exits. When the
        lock for the generation on disk is free, its writer is gone and the
        resident must stop trusting that ACK now rather than when its lease
        runs out, even while an older publisher still holds its own lock.
        Current Windows publishers record a process generation for the
        resident to check before it withdraws the ACK.
        """

        path = self._direct_lane_ack_path()
        try:
            if os.name == "nt":
                prune_windows_ack(self.guard_home, path)
                return
            if not path.parent.is_dir():
                return
            _ = retire_posix_ack_natively(self.guard_home)
        except FileNotFoundError:
            pass
        except (OSError, RuntimeError):
            # The lease still bounds how long the resident can trust it.
            return

    def _release_direct_lane_liveness(self) -> None:
        descriptor = self._direct_lane_liveness_fd
        self._direct_lane_liveness_fd = None
        self._direct_lane_liveness_generation = None
        if descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(descriptor)

    def _bind_direct_lane_liveness(self, descriptor: int, generation: int) -> None:
        self._release_direct_lane_liveness()
        self._direct_lane_liveness_fd = descriptor
        self._direct_lane_liveness_generation = generation

    def _write_direct_lane_ack_locked(self, *, unless_superseded: bool = False) -> None:
        """Write the ACK for the current target.

        With `unless_superseded`, a renewal leaves an ACK that names a newer
        generation alone. Publishers in other processes share the file, so on
        POSIX the check and the replace run under one exclusive file lock that
        every writer takes; otherwise a newer ACK written between them could
        be replaced with this publisher's older one.
        """

        target = self._direct_lane_ack_target
        if target is None:
            return
        generation = target[0]
        path = self._direct_lane_ack_path()
        try:
            if os.name == "nt":
                if self._windows_ack is None:
                    self._windows_ack = WindowsAckPublication()
                expiry = self._windows_ack.issue_natively(
                    self.guard_home, path, target, renew=unless_superseded, runtime_features=self._windows_ack_features
                )
                if expiry:
                    self._direct_lane_written_target = target
                    self._direct_lane_lease_expires_at_ms = expiry
                    if self._windows_ack_reclaim is not None:
                        self._windows_ack_reclaim.settled()
                return

            def prepare() -> None:
                if self._direct_lane_liveness_generation != generation:
                    descriptor = hold_native_liveness(self.guard_home, generation)
                    if descriptor is None:
                        raise OSError("native POSIX generation lease unavailable")
                    self._bind_direct_lane_liveness(descriptor, generation)

            answer = write_posix_ack_natively(self.guard_home, target, renew=unless_superseded, prepare=prepare)
            if answer is None:
                raise OSError("native POSIX ACK command unavailable")
            if answer.get("outcome") == "superseded":
                return
            expiry = answer.get("lease_expires_at_ms")
            if answer.get("outcome") != "unavailable":
                # An unanswered write may have committed. Retain its exact
                # ownership for the next Rust withdrawal.
                self._direct_lane_written_target = target
            if answer.get("outcome") != "written" or type(expiry) is not int or expiry <= _now_ms():
                raise OSError("native POSIX ACK write was not confirmed")
            self._direct_lane_lease_expires_at_ms = expiry
        except (OSError, RuntimeError) as error:
            # Without a fresh ACK file the resident defers every direct hook.
            self._direct_lane_lease_expires_at_ms = 0
            if os.name == "nt" and self._direct_evidence_drain_enabled:
                if self._windows_ack_reclaim is None:
                    self._windows_ack_reclaim = WindowsAckReclaim()
                self._windows_ack_reclaim.note(error)
            self._release_workspace_readiness_lease()


def _now_ms() -> int:
    return time.time_ns() // 1_000_000
