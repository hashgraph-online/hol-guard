"""Bounded transport poller for the resident's direct-evidence diagnostics."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Protocol, cast

from .resident_evidence_batch import decode_batch as _decode_batch

EVIDENCE_BATCH_FEATURE = "hook-direct-evidence-batch-v1"
EVIDENCE_CONSUMER_FEATURE = "hook-direct-evidence-consumer-v1"
WINDOWS_EVIDENCE_CONSUMER_FEATURE = "hook-direct-evidence-consumer-windows-v1"
EVIDENCE_HEALTH_FEATURE = "hook-direct-evidence-health-v1"
EVIDENCE_HEALTH_ACK_FEATURE = "hook-direct-evidence-health-ack-v1"
_EVIDENCE_RECOVERY_FEATURE = "hook-direct-evidence-recovery-v1"
EVIDENCE_SCHEDULED_RECOVERY_FEATURE = "hook-direct-evidence-scheduled-recovery-v1"
EVIDENCE_SHUTDOWN_RECOVERY_FEATURE = "hook-direct-evidence-shutdown-recovery-v1"
_EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE = "hook-direct-evidence-shutdown-recovery-v2"
_EVIDENCE_SHUTDOWN_WAIT_FEATURE = "hook-direct-evidence-shutdown-wait-v1"
_EVIDENCE_OBSERVATION_FEATURE = "hook-direct-evidence-observation-v1"
_EVIDENCE_HEALTH_TRANSITION_FEATURE = "hook-direct-evidence-health-transition-v1"
_EVIDENCE_POLL_FEATURE = "hook-direct-evidence-poll-v1"
_EVIDENCE_SCHEDULED_OBSERVATION_FEATURE = "hook-direct-evidence-scheduled-observation-v1"
_DRAIN_INTERVAL_SECONDS = 0.25
# While the queue stays empty the poll interval doubles up to this. Each poll
# is a resident request, and on a loaded host a steady four a second keeps a
# resident client busy that hooks then wait for. The resident queue holds far
# more than hooks produce in this long.
_IDLE_INTERVAL_MAX_SECONDS = 2.0
_DRAIN_TIMEOUT_SECONDS = 2.0


class _DrainHost(Protocol):
    @property
    def guard_home(self) -> Path: ...

    @property
    def policy_snapshot_publisher(self) -> object: ...

    @property
    def activity_writer(self) -> object | None: ...


def _counts(value: object) -> tuple[int, int, int] | None:
    if isinstance(value, dict):
        pages, records, failures = (value.get(field) for field in ("pages", "records", "failures"))
        if type(pages) is int and type(records) is int and type(failures) is int and min(pages, records, failures) >= 0:
            return pages, records, failures
    return None


class ResidentEvidenceDrain:
    """Poll the resident's direct-evidence queue without recording in Python."""

    def __init__(
        self,
        host: _DrainHost,
        *,
        interval_seconds: float = _DRAIN_INTERVAL_SECONDS,
        transport: Callable[[], tuple[Path, Callable[..., bytes | None]] | None] | None = None,
    ) -> None:
        self._host = host
        self._interval_seconds = interval_seconds
        self._transport = transport or self._publisher_transport
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.pages = 0
        self.records = 0
        self.failures = 0
        self.last_failure: str | None = None
        self._pending_store_fatal: tuple[str, str] | None = None
        self._store_fatal_ack: tuple[str, str] | None = None
        self._consumer_totals: tuple[str, int, int, int] | None = None
        self._consumer_quiesced: bool | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="hol-guard-resident-evidence", daemon=True)
        self._thread.start()

    def stop(self, *, timeout_seconds: float = 1.0) -> bool:
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if thread is not None and thread.is_alive():
            return False
        while True:
            more = self.drain_once(deadline_monotonic=deadline)
            handoff_complete = (
                self._consumer_quiesced is not False
                and self._pending_store_fatal is None
                and self._store_fatal_ack is None
            )
            if not more and handoff_complete:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return handoff_complete
            if not more:
                # The resident may still be committing a page or waiting for a
                # producer reservation, or the fatal ACK may need another poll.
                time.sleep(min(remaining, 0.01))

    def drain_once(self, *, deadline_monotonic: float | None = None) -> bool:
        more, _ = self._drain_once(deadline_monotonic=deadline_monotonic)
        return more

    def _drain_once(
        self, *, deadline_monotonic: float | None = None, previous_wait_seconds: float | None = None
    ) -> tuple[bool, float | None]:
        from .native_runtime import _isolated_environment

        consumer = self._consumer_publication()
        shutdown = deadline_monotonic is not None
        attempted = self._consumer_attempt() if shutdown else None
        requires_consumer_proof = consumer is not None or attempted is not None
        if shutdown:
            self._consumer_quiesced = False if requires_consumer_proof else None
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            return False, None
        transport = self._transport()
        if transport is None:
            return False, None
        executable, client = transport
        request_deadline = time.monotonic() + _DRAIN_TIMEOUT_SECONDS
        if deadline_monotonic is not None:
            request_deadline = min(request_deadline, deadline_monotonic)
        remaining = request_deadline - time.monotonic()
        if remaining <= 0:
            return False, None
        budget_ms = max(1, int(remaining * 1_000))
        # Give the final page and the reply time before the client times out.
        batch_budget_ms = budget_ms - min(250, budget_ms // 4)
        scheduled_recovery = (
            not shutdown
            and consumer is not None
            and self._supports_feature(executable, EVIDENCE_SCHEDULED_RECOVERY_FEATURE)
        )
        native_shutdown_recovery = (
            shutdown
            and requires_consumer_proof
            and self._supports_feature(executable, EVIDENCE_SHUTDOWN_RECOVERY_FEATURE)
        )
        native_failure_selection = native_shutdown_recovery and self._supports_feature(
            executable, _EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE
        )
        resident_owns_recovery = scheduled_recovery or native_failure_selection
        health_handoff = not resident_owns_recovery and (
            native_shutdown_recovery or self._supports_health_handoff(executable)
        )
        ack = self._store_fatal_ack if health_handoff else None
        native_health_ack = (
            health_handoff
            and requires_consumer_proof
            and self._supports_feature(executable, EVIDENCE_HEALTH_ACK_FEATURE)
        )
        native_health = native_health_ack and (not shutdown or native_shutdown_recovery)
        check = self._pending_store_fatal if native_health_ack and ack is None else None
        batch_request: dict[str, object] = {"budget_ms": batch_budget_ms, "shutdown": shutdown}
        native_observation = self._supports_feature(executable, _EVIDENCE_OBSERVATION_FEATURE)
        native_health_transition = (
            native_observation
            and health_handoff
            and self._supports_feature(executable, _EVIDENCE_HEALTH_TRANSITION_FEATURE)
        )
        native_poll = (
            native_observation
            and not shutdown
            and previous_wait_seconds is not None
            and self._supports_feature(executable, _EVIDENCE_POLL_FEATURE)
        )
        if native_observation:
            previous = self._consumer_totals
            cursor = None
            if previous is not None:
                epoch, pages, records, failures = previous
                cursor = {"epoch": epoch, "totals": {"pages": pages, "records": records, "failures": failures}}
            observation: dict[str, object] = {"cursor": cursor}
            if native_poll:
                observation["poll"] = {
                    "interval_seconds": self._interval_seconds,
                    "previous_wait_seconds": previous_wait_seconds,
                }
            if native_health_transition:
                pending = self._pending_store_fatal
                observation["health"] = {
                    "pending": {"epoch": pending[0], "id": pending[1]} if pending is not None else None,
                    "native_check": native_health,
                }
            batch_request["observation"] = observation
        if requires_consumer_proof and not self._supports_feature(executable, EVIDENCE_CONSUMER_FEATURE):
            return False, None
        if attempted is not None:
            batch_request["consumer_candidates"] = {
                "attempted": attempted[0],
                "previous": consumer[1] if consumer is not None else None,
                "resident_generation": attempted[1],
            }
        elif consumer is not None:
            batch_request["consumer"] = {"resident_generation": consumer[0], "publication": consumer[1]}
        if ack is not None:
            batch_request["store_fatal_ack"] = {"epoch": ack[0], "id": ack[1]}
        if check is not None:
            batch_request["store_fatal_check"] = {"epoch": check[0], "id": check[1]}
            if native_health and (
                native_shutdown_recovery or self._supports_feature(executable, _EVIDENCE_RECOVERY_FEATURE)
            ):
                batch_request["recover_store"] = True
        if native_failure_selection:
            batch_request["recover_store"] = True
            if (
                consumer is not None
                and attempted is None
                and self._pending_store_fatal is None
                and self._store_fatal_ack is None
                and self._supports_feature(executable, _EVIDENCE_SHUTDOWN_WAIT_FEATURE)
            ):
                batch_request["wait_for_quiescence"] = True
        payload = json.dumps(
            {
                "operation": "hook_direct_evidence_commit",
                "deadline_budget_ms": budget_ms,
                "request": {
                    "guard_home": str(self._host.guard_home),
                    "batch": batch_request,
                },
            },
            separators=(",", ":"),
        ).encode("utf-8")
        try:
            output = client(
                executable=executable,
                guard_home=self._host.guard_home,
                environment=_isolated_environment(),
                payload=payload,
                deadline_monotonic=request_deadline,
            )
        except Exception:
            output = None
        batch = _decode_batch(
            output,
            None
            if resident_owns_recovery or native_health_transition
            else lambda epoch, fatal, repair_id: self._recover_writer_store(
                epoch,
                fatal,
                deadline_monotonic,
                health_handoff=health_handoff,
                native_health=native_health,
                repair_confirmed=repair_id == fatal.get("id") and check == (epoch, repair_id),
            ),
        )
        if batch is None:
            self.failures += 1
            return False, None
        decoded: object = None
        if output is not None:
            try:
                decoded = json.loads(output)
            except (TypeError, ValueError):
                decoded = None
        if resident_owns_recovery:
            self._pending_store_fatal = None
            self._store_fatal_ack = None
        elif native_health_transition:
            if not isinstance(decoded, dict) or not self._apply_health_transition(
                decoded, deadline_monotonic, native_health, ack
            ):
                self.failures += 1
        elif isinstance(decoded, dict):
            self._apply_legacy_health_reply(decoded, ack, check)
        self.last_failure = (
            decoded.get("failure") if isinstance(decoded, dict) and isinstance(decoded.get("failure"), str) else None
        )
        pages, count, more, failed = batch
        next_wait_seconds = None
        if native_observation:
            observed = decoded.get("observation") if isinstance(decoded, dict) else None
            if not isinstance(observed, dict) or not self._apply_observation(observed):
                self.failures += 1
            elif native_poll:
                wait = observed.get("next_wait_seconds")
                if isinstance(wait, float) and 0 <= wait <= max(_IDLE_INTERVAL_MAX_SECONDS, self._interval_seconds):
                    next_wait_seconds = wait
        elif isinstance(decoded, dict) and (consumer is not None if attempted is None else "consumer" in decoded):
            self._observe_consumer(decoded, shutdown=shutdown)
        else:
            self.pages += pages
            self.records += count
            self.failures += int(failed)
            if isinstance(decoded, dict):
                self._observe_native_totals(decoded.get("epoch"), decoded.get("native_totals"))
            if attempted is not None:
                self._consumer_quiesced = isinstance(decoded, dict) and decoded.get("legacy_quiesced") is True
        return more, next_wait_seconds

    def _apply_health_transition(
        self, reply: dict[str, object], deadline: float | None, native_health: bool, ack: tuple[str, str] | None
    ) -> bool:
        observation = reply.get("observation")
        transition = observation.get("health") if isinstance(observation, dict) else None
        if not isinstance(transition, dict):
            return False
        clear_ack, recover = transition.get("clear_ack"), transition.get("recover")
        epoch = reply.get("epoch")
        pending, fatal = transition.get("pending"), reply.get("store_fatal")
        if type(clear_ack) is not bool or type(recover) is not bool or not isinstance(epoch, str):
            return False
        identifier = None
        if pending is not None:
            if not isinstance(pending, dict) or pending.get("epoch") != epoch:
                return False
            identifier = pending.get("id")
            if not isinstance(identifier, str):
                return False
        if recover:
            if not isinstance(fatal, dict) or not isinstance(fatal.get("id"), str):
                return False
            with suppress(Exception):
                self._recover_writer_store(
                    epoch, fatal, deadline, health_handoff=True, native_health=native_health, repair_confirmed=True
                )
        self._pending_store_fatal = (epoch, identifier) if identifier is not None else None
        if clear_ack and self._store_fatal_ack == ack:
            self._store_fatal_ack = None
        return True

    def _apply_legacy_health_reply(
        self, reply: dict[str, object], ack: tuple[str, str] | None, check: tuple[str, str] | None
    ) -> None:
        epoch, acknowledged = reply.get("epoch"), reply.get("store_fatal_ack")
        pending = self._pending_store_fatal
        if pending is not None and epoch != pending[0]:
            self._pending_store_fatal = None
        if check is not None and self._pending_store_fatal == check and (epoch, acknowledged) == check:
            self._pending_store_fatal = None
        if ack is not None and self._store_fatal_ack == ack and (epoch != ack[0] or acknowledged == ack[1]):
            self._store_fatal_ack = None
            if self._pending_store_fatal == ack:
                self._pending_store_fatal = None

    def _apply_observation(self, value: object) -> bool:
        if not isinstance(value, dict):
            return False
        delta = _counts(value.get("delta"))
        quiesced = value.get("quiesced")
        if delta is None or (quiesced is not None and type(quiesced) is not bool):
            return False
        cursor = value.get("cursor")
        if cursor is not None:
            if not isinstance(cursor, dict) or not isinstance(epoch := cursor.get("epoch"), str):
                return False
            totals = _counts(cursor.get("totals"))
            if totals is None:
                return False
            self._consumer_totals = (epoch, *totals)
        self.pages += delta[0]
        self.records += delta[1]
        self.failures += delta[2]
        if quiesced is not None:
            self._consumer_quiesced = quiesced
        return True

    def _observe_consumer(self, decoded: dict[str, object], *, shutdown: bool) -> None:
        raw_status = decoded.get("consumer")
        if not isinstance(raw_status, dict):
            return
        status = cast("dict[str, object]", raw_status)
        if self._observe_native_totals(decoded.get("epoch"), status.get("totals")) and shutdown:
            self._consumer_quiesced = status.get("quiesced") is True

    def _observe_native_totals(self, epoch: object, raw_totals: object) -> bool:
        totals = _counts(raw_totals)
        if not isinstance(epoch, str) or totals is None:
            return False
        pages, records, failures = totals
        previous = self._consumer_totals
        if previous is not None and previous[0] == epoch:
            if pages < previous[1] or records < previous[2] or failures < previous[3]:
                return False
            self.pages += pages - previous[1]
            self.records += records - previous[2]
            self.failures += failures - previous[3]
        else:
            self.pages += pages
            self.records += records
            self.failures += failures
        self._consumer_totals = (epoch, pages, records, failures)
        return True

    def _consumer_publication(self) -> tuple[int, str] | None:
        reader = getattr(self._host.policy_snapshot_publisher, "direct_evidence_consumer", None)
        return cast("tuple[int, str] | None", reader()) if callable(reader) else None

    def _consumer_attempt(self) -> tuple[str, int | None] | None:
        reader = getattr(self._host.policy_snapshot_publisher, "direct_evidence_consumer_attempt", None)
        return cast("tuple[str, int | None] | None", reader()) if callable(reader) else None

    def _recover_writer_store(
        self,
        epoch: str,
        fatal: dict[str, object],
        deadline_monotonic: float | None,
        *,
        health_handoff: bool,
        native_health: bool,
        repair_confirmed: bool,
    ) -> None:
        identifier = fatal.get("id") if health_handoff else None
        if isinstance(identifier, str):
            self._pending_store_fatal = (epoch, identifier)
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            return
        if native_health and not repair_confirmed:
            return
        if health_handoff:
            recover = getattr(self._host.activity_writer, "recover_drain_store_fatal", None)
            if callable(recover) and isinstance(identifier, str) and (epoch, identifier) != self._store_fatal_ack:
                if native_health:
                    # A repair can report replacement without proving the new
                    # file healthy. The next native check still owns the ACK.
                    recover(fatal, accept_healthy=False)
                elif recover(fatal) == identifier:
                    self._store_fatal_ack = (epoch, identifier)
            return
        stats = getattr(self._host.activity_writer, "stats", None)
        if callable(stats):
            _ = stats()

    def _supports_health_handoff(self, executable: Path) -> bool:
        return self._supports_feature(executable, EVIDENCE_HEALTH_FEATURE) and callable(
            getattr(self._host.activity_writer, "recover_drain_store_fatal", None)
        )

    def _supports_feature(self, executable: Path, feature: str) -> bool:
        status = getattr(self._host.policy_snapshot_publisher, "_last_runtime_status", None)
        identity = getattr(status, "identity", None)
        capabilities = getattr(status, "capabilities", None)
        return getattr(identity, "path", None) == executable and feature in getattr(capabilities, "features", ())

    def _publisher_transport(self) -> tuple[Path, Callable[..., bytes | None]] | None:
        transport = getattr(self._host.policy_snapshot_publisher, "direct_evidence_transport", None)
        if not callable(transport):
            return None
        return cast("tuple[Path, Callable[..., bytes | None]] | None", transport())

    def _run(self) -> None:
        from .native_resident_client_pool import background_resident_lane

        with background_resident_lane():
            wait_seconds = self._interval_seconds
            while not self._stop.is_set():
                more = False
                native_wait = None
                records = self.records
                with suppress(Exception):
                    if not self._resident_schedules_observation():
                        more, native_wait = self._drain_once(previous_wait_seconds=wait_seconds)
                if more:
                    wait_seconds = self._interval_seconds
                    continue
                if native_wait is not None:
                    wait_seconds = native_wait
                else:
                    wait_seconds = self._next_wait_seconds(wait_seconds, drained=self.records != records)
                self._stop.wait(wait_seconds)

    def _resident_schedules_observation(self) -> bool:
        # Check publication on every wake so a downgrade or changed owner
        # resumes compatibility polling. Shutdown still requests a final proof.
        if (
            self._pending_store_fatal is not None
            or self._store_fatal_ack is not None
            or self._consumer_attempt() is not None
            or self._consumer_publication() is None
        ):
            return False
        reader = getattr(self._host.policy_snapshot_publisher, "current_runtime_status", None)
        status = reader() if callable(reader) else None
        capabilities = getattr(status, "capabilities", None)
        features = getattr(capabilities, "features", ())
        return (
            _EVIDENCE_SCHEDULED_OBSERVATION_FEATURE in features
            and EVIDENCE_SCHEDULED_RECOVERY_FEATURE in features
            and _EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE in features
        )

    def _next_wait_seconds(self, previous: float, *, drained: bool) -> float:
        """Poll at the base interval after records arrive; back off while idle."""

        if drained:
            return self._interval_seconds
        return min(max(previous * 2, self._interval_seconds), max(_IDLE_INTERVAL_MAX_SECONDS, self._interval_seconds))


__all__ = [
    "EVIDENCE_BATCH_FEATURE",
    "EVIDENCE_CONSUMER_FEATURE",
    "EVIDENCE_HEALTH_FEATURE",
    "EVIDENCE_SCHEDULED_RECOVERY_FEATURE",
    "EVIDENCE_SHUTDOWN_RECOVERY_FEATURE",
    "WINDOWS_EVIDENCE_CONSUMER_FEATURE",
    "ResidentEvidenceDrain",
]
