"""Asynchronous publication, acknowledgement and retry of native snapshots."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, cast

from .catalog_delivery import lifecycle
from .native_command_control_authority_io import hold_command_control_authority_lock
from .native_policy_snapshot_codec import _strict_json_loads_v3
from .native_policy_snapshot_constants import (
    _PUBLISH_RETRY_MAX_SECONDS,
    _REQUIRED_PUBLISH_FEATURES,
    _TRANSIENT_PUBLISH_RETRY_MAX_SECONDS,
    POSTURE_RETIREMENT_FEATURE,
    TRANSIENT_PUBLICATION_ERRORS,
    NativePolicySnapshotError,
)
from .native_policy_snapshot_direct_lane import (
    contained_sink_command,
    direct_lane_binding,
    direct_lane_integrity_key,
    local_cli_block_rules_present,
    with_direct_hook_state,
)
from .native_policy_snapshot_direct_lane_owner import (
    WINDOWS_WORKSPACE_READINESS_LEASE_FEATURE,
    WORKSPACE_READINESS_LEASE_FEATURE,
    WorkspaceReadinessLease,
)
from .native_policy_snapshot_direct_lane_review import recheckable_review_facts, with_review_facts
from .native_policy_snapshot_direct_lane_saved import refresh_integrity_state, with_saved_decision_state
from .native_policy_snapshot_direct_lane_structured import bound_structured_output_view, with_structured_output_view
from .native_policy_snapshot_harness_postures import (
    HARNESS_POSTURES_BINDING_KEY,
    POSTURE_COMMIT_FEATURE,
    POSTURE_RESIDENT_CONFIRMATION_FEATURE,
    commit_native_harness_postures,
    sidecar_generation_to_retire,
    signed_watch_ends,
    valid_harness_postures,
    write_harness_postures_sidecar,
)
from .native_policy_snapshot_publisher_transport import (
    NativePolicySnapshotRetryError,
    publication_resident_observation,
)
from .native_policy_snapshot_reconcile import reconcile_policy_inputs
from .native_process_stop_scope import native_process_stop_scope
from .native_resident_client_pool import background_resident_lane
from .resident_evidence_drain import (
    EVIDENCE_BATCH_FEATURE,
    EVIDENCE_CONSUMER_FEATURE,
    EVIDENCE_HEALTH_FEATURE,
    WINDOWS_EVIDENCE_CONSUMER_FEATURE,
)

if TYPE_CHECKING:
    from pathlib import Path

    from .native_policy_snapshot_publisher import NativePolicySnapshotPublisher
    from .native_policy_snapshot_resident_recovery import ResidentRecoveryPlan


def _publisher_api():
    from . import native_policy_snapshot_publisher

    return native_policy_snapshot_publisher


class NativePolicySnapshotPublicationMixin:
    @property
    def _closed(self) -> bool:
        return cast("NativePolicySnapshotPublisher", self)._close_event.is_set()

    def _run(self) -> None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        # ContextVar bindings from the starting thread do not propagate here;
        # rebind so observed-identity digests resolve this store's resident.
        from .native_context import bind_context_digest_home

        bind_context_digest_home(publisher.guard_home)
        with native_process_stop_scope(publisher._close_event), background_resident_lane():
            self._run_until_closed(publisher)

    def _run_until_closed(self, publisher: NativePolicySnapshotPublisher) -> None:
        while True:
            with publisher._condition:
                if publisher._closed:
                    return
                publisher._mark_expired_locked()
            reconcile_policy_inputs(publisher)
            with publisher._condition:
                if publisher._closed:
                    return
                publisher._mark_expired_locked()
            # Renewal writes the direct-lane ACK file, which on Windows is
            # several resident round trips. `_ACK_LOCK` already orders it
            # against invalidation, so hooks waiting on the barrier lock do
            # not wait for the file write too.
            publisher._renew_direct_lane_ack()
            with publisher._condition:
                if publisher._closed:
                    return
                now = publisher._monotonic_clock()
                wait_seconds = publisher._poll_interval_seconds
                if publisher._retry_not_before_monotonic is not None:
                    wait_seconds = min(
                        wait_seconds,
                        max(0.0, publisher._retry_not_before_monotonic - now),
                    )
                if publisher._acked and publisher._renewal_due_monotonic is not None:
                    wait_seconds = min(
                        wait_seconds,
                        max(0.0, publisher._renewal_due_monotonic - now),
                    )
            publisher._publish_event.wait(timeout=wait_seconds)
            publisher._publish_event.clear()
            with publisher._condition:
                if publisher._closed:
                    return
                publisher._mark_expired_locked()
            publisher._renew_direct_lane_ack()
            with publisher._condition:
                if publisher._closed:
                    return
                now = publisher._monotonic_clock()
                if (
                    publisher._acked
                    and publisher._renewal_due_monotonic is not None
                    and now >= publisher._renewal_due_monotonic
                ):
                    snapshot = publisher._snapshot
                    generation = snapshot.get("generation") if snapshot is not None else None
                    publisher._renewal_due_monotonic = None
                    publisher._renewal_after_generation = (
                        generation if isinstance(generation, int) and generation > 0 else None
                    )
                    publisher._retry_not_before_monotonic = now
                    publisher._failure_count = 0
                should_publish = (
                    not publisher._closed
                    and (not publisher._acked or publisher._renewal_after_generation is not None)
                    and (publisher._retry_not_before_monotonic is None or now >= publisher._retry_not_before_monotonic)
                )
                renewal_after_generation = publisher._renewal_after_generation
            if should_publish:
                publisher._note_publish_attempt()
                publisher._publish_once(renew_after_generation=renewal_after_generation)

    def _recheck_direct_lane_review_facts(self) -> None:
        """Rebind the lane once a review fact no policy input covers moves.

        Config files carry the blocked-request mode and are watched inputs,
        and the store's source never changes. The approval center origin lives
        in the daemon's runtime state row and the working directory in this
        process, so they are compared here. A change closes the direct lane
        and queues a republish that keeps the daemon's own ACK.
        """

        publisher = cast("NativePolicySnapshotPublisher", self)
        bound = publisher._direct_lane_review_facts
        if bound is None or publisher._direct_lane_ack_target is None:
            return
        current = recheckable_review_facts(publisher.store)
        if current is None or current == bound:
            return
        # A lane published before the daemon recorded where it listens binds
        # no origin, so learning it moves nothing; the next publish binds it.
        if bound[0] is None and current[1] == bound[1]:
            return
        publisher._rebind_direct_lane()

    def _recheck_direct_lane_structured_output(self) -> None:
        """Rebind the lane once the managed-policy view it carries moves.

        Each reconcile compiles the configs again. A managed policy outside
        the watched files, such as one in the Windows registry, changes the
        view without changing an input, so it is compared here.
        """

        publisher = cast("NativePolicySnapshotPublisher", self)
        bound = publisher._direct_lane_structured_output
        if bound is None or publisher._direct_lane_ack_target is None:
            return
        if publisher._compiled_structured_output_view == bound:
            return
        publisher._rebind_direct_lane()

    def _rebind_direct_lane(self) -> None:
        """Close the direct lane and queue a republish under the daemon's ACK."""

        publisher = cast("NativePolicySnapshotPublisher", self)
        publisher._close_direct_lane_ack()
        with publisher._condition:
            publisher._direct_lane_review_facts = None
            publisher._direct_lane_structured_output = None
            publisher._direct_lane_mcp_relay = None
            snapshot = publisher._snapshot
            generation = snapshot.get("generation") if snapshot is not None else None
            if publisher._closed or not publisher._acked or not isinstance(generation, int) or generation <= 0:
                return
            publisher._renewal_after_generation = generation
            publisher._retry_not_before_monotonic = publisher._monotonic_clock()
            publisher._failure_count = 0
        publisher._publish_event.set()

    def _record_error(
        self,
        error: str,
        *,
        retry_timing: tuple[int, float, float] | None = None,
        resident_recovery: ResidentRecoveryPlan | None = None,
    ) -> None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        safe = error.strip().lower()
        if not safe or len(safe) > 128 or not all(character.isalnum() or character in "_-=,:?" for character in safe):
            safe = "native_policy_snapshot_publish_failed"
        with publisher._condition:
            publisher._last_error = safe
            expires = publisher._snapshot.get("expires_at_ms") if publisher._snapshot else None
            if not (publisher._acked and isinstance(expires, int) and expires > int(publisher._wall_clock() * 1_000)):
                publisher._acked = False
            publisher._failure_count += 1
            revive_due = publisher._note_publish_failure_locked(safe, resident_recovery if safe == error else None)
            if retry_timing is not None and retry_timing[0] == publisher._failure_count and safe == error:
                _, delay, jitter = retry_timing
            else:
                delay = min(
                    _TRANSIENT_PUBLISH_RETRY_MAX_SECONDS
                    if safe in TRANSIENT_PUBLICATION_ERRORS
                    else _PUBLISH_RETRY_MAX_SECONDS,
                    publisher._poll_interval_seconds * (2 ** min(publisher._failure_count - 1, 5)),
                )
                retry_seed = hashlib.sha256(f"{publisher._failure_count}:{safe}".encode("ascii")).digest()
                retry_fraction = int.from_bytes(retry_seed[:2], "big") / float(1 << 16)
                jitter = min(0.1, publisher._poll_interval_seconds * 0.25) * retry_fraction
            publisher._retry_not_before_monotonic = publisher._monotonic_clock() + delay + jitter
            publisher._condition.notify_all()
        if revive_due:
            publisher._start_resident_revival()

    # Every authenticated read in one attempt shares a single verified runtime
    # instead of verifying and copying it again for each read.
    @lifecycle.one_runtime
    def _publish_once(self, *, renew_after_generation: int | None = None) -> None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._direct_evidence_publish_lock:
            self._publish_and_record_consumer(renew_after_generation=renew_after_generation)

    def _publish_and_record_consumer(self, *, renew_after_generation: int | None) -> None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        with publisher._condition:
            if publisher._closed:
                return
            if renew_after_generation is None:
                renew_after_generation = publisher._renewal_after_generation
            publish_epoch = publisher._epoch
        readiness_lease: WorkspaceReadinessLease | None = None
        try:
            # A cold verified read may itself migrate authenticated catalog
            # state and close the mutation barrier. Recapture once before IPC;
            # accepting its previous epoch would also hide concurrent changes.
            for attempt in range(2):
                with publisher._condition:
                    publish_epoch = publisher._epoch
                    # Compile exactly this set. A later workspace stays pending:
                    # compiling its overlay now would make the ACKed digest disagree
                    # with the settled-only reconcile and withdraw readiness home-wide.
                    compiled_workspaces = frozenset(publisher._workspace_paths)
                refresh_integrity_state(publisher.store)
                # Observe inputs before compiling: a later change leaves the resident
                # a stat mismatch, never a stale pass. The binding is optional, so an
                # observation failure only keeps the lane closed.
                try:
                    direct_lane = direct_lane_binding(
                        inputs=publisher._current_policy_input_stats(),
                        workspaces=compiled_workspaces,
                    )
                except (OSError, RuntimeError, ValueError, sqlite3.Error):
                    direct_lane = None
                local_cli_revision = publisher._current_local_cli_revision()
                # Probed after the revision: a rule saved in between fails the
                # revision recheck below rather than escaping the binding.
                local_cli_block_rules = local_cli_block_rules_present(publisher.store)
                provider_reader = getattr(publisher.store, "read_mcp_provider_authority_hash", None)
                provider_authority_hash = provider_reader() if callable(provider_reader) else None
                context = publisher._publication_context(workspaces=compiled_workspaces)
                if context is None:
                    return
                # The context may mint the integrity key, which moves the state
                # without a database write. Recapture so inputs follow the state.
                if attempt == 0 and refresh_integrity_state(publisher.store):
                    context = None
                    continue
                with publisher._condition:
                    if publisher._closed:
                        return
                    if publisher._epoch == publish_epoch:
                        break
                context = None
            else:
                return
            identity, capabilities, master_key, config, command_extensions, client = context
            features = getattr(capabilities, "features", ())
            evidence_owned = publisher.direct_evidence_bound() and EVIDENCE_BATCH_FEATURE in features
            bound_postures = valid_harness_postures(config.get(HARNESS_POSTURES_BINDING_KEY))
            bound_watch_ends = signed_watch_ends(bound_postures, publisher._compiled_watch_ends)
            # A posture-only change keeps the materialized generation. Move
            # past the sidecar's, so a publish that stops before the new
            # sidecar is written leaves the old one bound to nothing.
            posture_authority = None
            if POSTURE_RETIREMENT_FEATURE in features:
                posture_authority = {
                    "harness_postures": bound_postures,
                    "harness_watch_ends_at_us": bound_watch_ends[1],
                    "watch_ends_at_us": bound_watch_ends[0],
                }
            else:
                retired_generation = sidecar_generation_to_retire(
                    publisher.store, postures=bound_postures, watch_ends=bound_watch_ends
                )
                if retired_generation is not None:
                    renew_after_generation = max(renew_after_generation or 0, retired_generation)
            direct_lane = with_direct_hook_state(
                direct_lane,
                home_dir=publisher._direct_lane_home_dir(),
                harness_postures=bound_postures,
                local_cli_block_rules=local_cli_block_rules,
                evidence_drain=evidence_owned,
                contained_sink_command=contained_sink_command(),
                integrity_key=direct_lane_integrity_key(publisher.store),
                connector_setup_notice=evidence_owned,
                resident_activity=evidence_owned,
            )
            direct_lane = with_saved_decision_state(direct_lane, store=publisher.store)
            direct_lane = with_review_facts(
                direct_lane,
                store=publisher.store,
                blocked_request_mode=publisher._compiled_blocked_request_mode,
            )
            direct_lane = with_structured_output_view(
                direct_lane,
                view=publisher._compiled_structured_output_view,
            )
            direct_lane = publisher._with_mcp_relay_view(direct_lane)
            native_consumer = (
                evidence_owned
                and EVIDENCE_CONSUMER_FEATURE in features
                and EVIDENCE_HEALTH_FEATURE in features
                and publisher.native_evidence_consumer_enabled(features)
                # Preserve an unconfirmed nonce for shutdown until a
                # replacement binding is itself confirmed.
                and publisher.direct_evidence_consumer_attempt() is None
            )
            windows_publication: str | None = None
            accepted_windows_publication: str | None = None

            def confirm_windows_consumer(publication: object) -> None:
                nonlocal accepted_windows_publication
                if publication == windows_publication:
                    accepted_windows_publication = windows_publication

            readiness_feature = (
                WINDOWS_WORKSPACE_READINESS_LEASE_FEATURE if os.name == "nt" else WORKSPACE_READINESS_LEASE_FEATURE
            )
            if direct_lane is not None and readiness_feature in features:
                readiness_lease = publisher._new_workspace_readiness_lease()
                if readiness_lease is not None:
                    readiness_key = (
                        "windows_workspace_readiness_lease" if os.name == "nt" else "workspace_readiness_lease"
                    )
                    direct_lane = {**direct_lane, readiness_key: readiness_lease.binding}
                    if os.name != "nt" and native_consumer:
                        direct_lane["evidence_consumer"] = readiness_lease.publication
            if (
                direct_lane is not None
                and os.name == "nt"
                and native_consumer
                and WINDOWS_EVIDENCE_CONSUMER_FEATURE in features
            ):
                windows_publication = secrets.token_hex(16)
                direct_lane = {**direct_lane, "evidence_consumer": windows_publication}
            consumer_receipt: Callable[[object], None] | None = None
            if windows_publication is not None:
                consumer_receipt = confirm_windows_consumer
            elif readiness_lease is not None and os.name != "nt":
                consumer_receipt = readiness_lease.confirm_consumer
            resident_fingerprint_before = publisher._current_input_fingerprint()[1]
            resident_observation: list[object] = []
            renewal_due_at_ms: int | None = None

            def record_renewal_due(due_at_ms: int) -> None:
                nonlocal renewal_due_at_ms
                renewal_due_at_ms = due_at_ms

            def record_consumer_attempt(publication: str | None, resident_generation: int | None) -> None:
                if publication is not None and resident_generation is None:
                    resident_generation = publisher._live_resident_generation()
                publisher._record_direct_evidence_consumer_attempt(publication, resident_generation=resident_generation)

            try:
                business_source = publisher._compiled_business_source()
                # Shutdown can withdraw the lane while this publication is being prepared.
                if evidence_owned and not publisher.direct_evidence_bound():
                    return
                if (
                    direct_lane is not None
                    and "evidence_consumer" in direct_lane
                    and not publisher.native_evidence_consumer_enabled(features)
                ):
                    return
                with publisher._condition:
                    retry_timing = publisher._failure_count + 1, publisher._poll_interval_seconds
                    resident_recovery = publisher._resident_failure_streak, publisher._resident_revive_attempts
                snapshot, resident_generation = _publisher_api()._publish_snapshot_v3(
                    publisher=publisher,
                    identity=identity,
                    capabilities=capabilities,
                    config=config,
                    command_extensions=command_extensions,
                    master_key=master_key,
                    client=client,
                    renew_after_generation=renew_after_generation,
                    posture_authority=posture_authority,
                    direct_lane=direct_lane,
                    readiness_receipt=readiness_lease.confirm if readiness_lease is not None else None,
                    consumer_attempt=record_consumer_attempt,
                    consumer_receipt=consumer_receipt,
                    renewal_receipt=record_renewal_due,
                    observation_receipt=resident_observation.append,
                    retry_timing=retry_timing,
                    resident_recovery=resident_recovery,
                    business_policy=(
                        cast(Mapping[str, object], _strict_json_loads_v3(business_source.binding_bytes))
                        if business_source is not None
                        else None
                    ),
                )
                consumer = (
                    (resident_generation, readiness_lease.publication)
                    if readiness_lease is not None and readiness_lease.consumer_confirmed
                    else None
                )
                if accepted_windows_publication is not None:
                    consumer = (resident_generation, accepted_windows_publication)
                publisher._record_direct_evidence_consumer(consumer)
            finally:
                # The master is only an ephemeral input to derivation/signing;
                # never retain it in publisher state or an exception context.
                master_key = None
            resident_fingerprint, resident_directory_fingerprint = publication_resident_observation(
                publisher, resident_observation
            )
            # A separate process may commit authority while the resident is
            # acknowledging this candidate. Re-read verified authority outside
            # the hook barrier and reject an ACK for the earlier controls.
            if publisher._compiled_command_extensions() != command_extensions and snapshot.get("mode") != "observe":
                with publisher._condition:
                    publisher._acked = False
                raise NativePolicySnapshotError("native_command_control_binding_changed")
            if publisher._compiled_business_source() != business_source:
                with publisher._condition:
                    publisher._acked = False
                raise NativePolicySnapshotError("native_business_source_binding_changed")
            if publisher._current_local_cli_revision() != local_cli_revision:
                with publisher._condition:
                    publisher._acked = False
                raise NativePolicySnapshotError("native_local_cli_revision_changed")
            if callable(provider_reader) and provider_reader() != provider_authority_hash:
                with publisher._condition:
                    publisher._acked = False
                raise NativePolicySnapshotError("native_provider_catalog_changed")
            with hold_command_control_authority_lock(publisher.guard_home, shared=True):
                source_matches = publisher._compiled_business_source() == business_source
                with publisher._condition:
                    # A mutation may have invalidated the barrier in flight; an
                    # older ACK must not make that newer policy appear ready.
                    if publisher._closed or publisher._epoch != publish_epoch:
                        return
                    if not source_matches:
                        publisher._acked = False
                        raise NativePolicySnapshotError("native_business_source_binding_changed")
                    # Bind the ACK to the resident observed before publication,
                    # after publication, and at the barrier commit point.
                    resident_confirmation: dict[str, object] | None = None
                    if POSTURE_COMMIT_FEATURE in features and POSTURE_RESIDENT_CONFIRMATION_FEATURE in features:
                        resident_confirmation = {
                            "before": resident_fingerprint_before,
                            "observed": resident_fingerprint,
                            "directory": resident_directory_fingerprint,
                            "resident_generation": resident_generation,
                        }
                    else:
                        confirmed = publisher._confirm_resident_fingerprint(
                            resident_fingerprint_before,
                            resident_fingerprint,
                            resident_generation,
                            resident_directory_fingerprint,
                        )
                        if confirmed is None and not (
                            snapshot.get("mode") == "observe"
                            and _publisher_api()._same_resident_paths(resident_fingerprint_before, resident_fingerprint)
                            and publisher._resident_fingerprint_matches_generation(
                                resident_fingerprint, resident_generation
                            )
                        ):
                            publisher._acked = False
                            raise NativePolicySnapshotError("native_policy_snapshot_resident_changed")
                    generation = cast(int, snapshot["generation"])
                    policy_digest = cast(str, snapshot["policy_digest"])
                    if POSTURE_COMMIT_FEATURE in features:
                        try:
                            persisted_postures = commit_native_harness_postures(
                                identity.path,
                                publisher.guard_home,
                                generation=generation,
                                policy_digest=policy_digest,
                                postures=bound_postures,
                                watch_ends=bound_watch_ends,
                                resident_confirmation=resident_confirmation,
                            )
                        except NativePolicySnapshotError as error:
                            publisher._acked = False
                            if str(error) != "native_policy_snapshot_resident_changed":
                                publisher._close_direct_lane_ack()
                            raise
                    else:
                        persisted_postures = write_harness_postures_sidecar(
                            publisher.store,
                            generation=generation,
                            policy_digest=policy_digest,
                            postures=bound_postures,
                            watch_ends=bound_watch_ends,
                        )
                    # The first client request may create the resident generation
                    # state files. Treat those files as the state of this ACK,
                    # otherwise the observer loop immediately mistakes its own
                    # startup for a resident restart and withdraws the barrier
                    # under a concurrent hook. Keep the policy-input half from
                    # before publication so a config change observed during the
                    # request still forces a republish on the next poll.
                    if publisher._input_fingerprint is not None:
                        publisher._input_fingerprint = (publisher._input_fingerprint[0], resident_fingerprint)
                    publisher._snapshot = snapshot
                    publisher._resident_startup_required = False
                    publisher._published_config_digest = cast(str, snapshot["config_digest"])
                    publisher._published_local_cli_revision = local_cli_revision
                    publisher._published_policy_fingerprint = (
                        cast(str, snapshot["config_digest"]),
                        cast(str, snapshot["mode"]),
                        publisher._source_control_fingerprint(command_extensions, business_source),
                    )
                    publisher._observed_policy_fingerprint = publisher._published_policy_fingerprint
                    # Per-harness posture rides this same ACK: capture the
                    # overrides compiled into the snapshot being acknowledged,
                    # never a later re-read of config.toml.
                    # Bind only what the sidecar write persisted, so daemon hooks
                    # and readers of the signed file never disagree.
                    publisher._harness_postures = persisted_postures
                    publisher._acked = True
                    if publisher._harness_postures == bound_postures:
                        publisher._direct_lane_local_cli_revision = local_cli_revision
                        publisher._direct_lane_review_facts = (
                            (direct_lane.get("approval_center_origin"), direct_lane.get("review_host_cwd"))
                            if isinstance(direct_lane, Mapping)
                            else None
                        )
                        publisher._direct_lane_structured_output = bound_structured_output_view(direct_lane)
                        publisher._bind_relay_and_saved_state(direct_lane)
                        evidence_drain = isinstance(direct_lane, Mapping) and direct_lane.get("evidence_drain") is True
                        if publisher._publish_direct_lane_ack(
                            snapshot,
                            evidence_drain=evidence_drain,
                            readiness_lease=readiness_lease,
                            consumer=consumer,
                            runtime_features=features,
                        ):
                            readiness_lease = None
                    else:
                        # Daemon hooks read the persisted postures; a direct
                        # hook must never see a different Watch decision.
                        publisher._close_direct_lane_ack()
                    publisher._last_error = None
                    publisher._renewal_after_generation = None
                    publisher._failure_count = 0
                    publisher._note_resident_acknowledged_locked()
                    publisher._retry_not_before_monotonic = None
                    publisher._schedule_renewal_locked(snapshot, renewal_due_at_ms=renewal_due_at_ms)
                    publisher._commit_workspace_readiness_locked(compiled_workspaces)
                    publisher._condition.notify_all()
        except NativePolicySnapshotRetryError as error:
            publisher._record_error(str(error), retry_timing=error.timing, resident_recovery=error.recovery)
        except NativePolicySnapshotError as error:
            publisher._record_error(str(error))
        except (OSError, RuntimeError, TypeError, ValueError, AttributeError, sqlite3.Error) as error:
            publisher._record_error(type(error).__name__)
        finally:
            if readiness_lease is not None:
                readiness_lease.close()

    def _publication_context(
        self,
        *,
        workspaces: frozenset[Path] | None = None,
    ) -> tuple[Any, Any, bytes, Mapping[str, object], Mapping[str, object], Callable[..., bytes | None]] | None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        status_provider = publisher._status_provider
        if status_provider is None:
            from .native_runtime import native_runtime_status

            status_provider = native_runtime_status
        status = status_provider()
        with publisher._condition:
            publisher._last_runtime_status = status
        identity = getattr(status, "identity", None)
        capabilities = getattr(status, "capabilities", None)
        if (
            not getattr(status, "available", False)
            or not getattr(status, "compatible", False)
            or identity is None
            or capabilities is None
        ):
            publisher._record_error("native_policy_snapshot_runtime_unavailable")
            return None
        if not _REQUIRED_PUBLISH_FEATURES.issubset(set(getattr(capabilities, "features", ()))):
            with publisher._condition:
                publisher._acked = False
            publisher._record_error("native_policy_snapshot_protocol_unsupported")
            return None
        material_getter = getattr(publisher.store, "_policy_integrity_secret_material", None)
        if not callable(material_getter):
            publisher._record_error("native_policy_snapshot_integrity_key_unavailable")
            return None
        material: object = None
        try:
            material = material_getter(create=True)
            if (
                not isinstance(material, tuple)
                or len(material) != 2
                or not isinstance(material[0], bytes)
                or not isinstance(material[1], str)
            ):
                publisher._record_error("native_policy_snapshot_integrity_key_unavailable")
                return None
            config, _ = publisher._compiled_effective_policy(workspaces=workspaces)
            command_extensions = publisher._compiled_command_extensions()
            client = publisher._client_request
            if client is None:
                from .native_resident_client import native_resident_client_request

                client = native_resident_client_request
            return identity, capabilities, material[0], config, command_extensions, client
        finally:
            material = None
