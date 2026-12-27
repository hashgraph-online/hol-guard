"""Bounded transport poller for the resident's direct-evidence diagnostics."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Protocol, cast

from .hook_review.hook_fail_closed import EVIDENCE_DELIVERY
from .native_execution import _matches_variant
from .native_hook_availability import projected_route

_WIRE = EVIDENCE_DELIVERY["wire"]

_BUDGET = EVIDENCE_DELIVERY["budget"]
_PUBLICATION = EVIDENCE_DELIVERY["publication"]
EVIDENCE_BATCH_FEATURE = _PUBLICATION["batch"]
EVIDENCE_CONSUMER_FEATURE = _PUBLICATION["consumer"]
WINDOWS_EVIDENCE_CONSUMER_FEATURE = _PUBLICATION["windows"]
EVIDENCE_HEALTH_FEATURE = _PUBLICATION["health"]
EVIDENCE_HEALTH_ACK_FEATURE = _PUBLICATION["ack"]
EVIDENCE_SCHEDULED_RECOVERY_FEATURE, EVIDENCE_SHUTDOWN_RECOVERY_FEATURE = _PUBLICATION["recovery"]
_EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE = _PUBLICATION["select"]
_EVIDENCE_SHUTDOWN_WAIT_FEATURE = _PUBLICATION["wait"]
_EVIDENCE_CANDIDATE_SHUTDOWN_WAIT_FEATURE = _PUBLICATION["candidate_wait"]
_EVIDENCE_SCHEDULED_OBSERVATION_FEATURE = _PUBLICATION["scheduled"]
_DRAIN_INTERVAL_SECONDS = float(EVIDENCE_DELIVERY["interval_seconds"])
_IDLE_INTERVAL_MAX_SECONDS = float(EVIDENCE_DELIVERY["max_idle_seconds"])
_IDLE_MULTIPLIER = int(EVIDENCE_DELIVERY["idle_multiplier"])
_SCHEDULING = EVIDENCE_DELIVERY["scheduling"]
_RETIREMENT = _SCHEDULING["retirement"]
_DRAIN_TIMEOUT_SECONDS = _BUDGET["timeout_ms"] / 1_000


def _decode_batch(output: bytes | None) -> tuple[int, int, bool, bool, dict[str, object]] | None:
    if not output:
        return None
    try:
        page = json.loads(output)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(page, dict) or not _matches_variant(page, _WIRE["page"], extensible=True):
        return None
    return page["pages"], page["record_count"], page["more"], page["failed"], page


class _DrainHost(Protocol):
    @property
    def guard_home(self) -> Path: ...

    @property
    def policy_snapshot_publisher(self) -> object: ...

    @property
    def activity_writer(self) -> object | None: ...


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
        self._consumer_totals: dict[str, object] | None = None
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
            waiting = self._consumer_quiesced is False
            action = _RETIREMENT["finish"][int(more)][int(self._health_clear())][int(waiting)]
            if action == "done":
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if action == "wait":
                time.sleep(min(remaining, _RETIREMENT["retry_seconds"]))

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
        if shutdown and requires_consumer_proof:
            self._consumer_quiesced = False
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
        batch_budget_ms = budget_ms - min(_BUDGET["reserve_ms"], budget_ms // _BUDGET["divisor"])
        features = self._runtime_features(executable)
        if requires_consumer_proof and EVIDENCE_CONSUMER_FEATURE not in features:
            return False, None
        plans = EVIDENCE_DELIVERY["shutdown" if shutdown else "poll"]
        rows = plans["consumer" if requires_consumer_proof else "unbound"]
        # Match against one snapshot. A concurrent upgrade must not mix
        # features from different resident generations in the same request.
        send = next(
            row["send"]
            for row in rows
            if features.issuperset(row["requires"])
            and (
                not row.get("writer")
                or callable(getattr(self._host.activity_writer, "recover_drain_store_fatal", None))
            )
        )
        resident_owns_recovery = "resident" in send
        health_handoff = "handoff" in send
        native_health = "native" in send
        ack = self._store_fatal_ack if health_handoff else None
        check = self._pending_store_fatal if "check" in send and ack is None else None
        batch_request: dict[str, object] = {"budget_ms": batch_budget_ms, "shutdown": shutdown}
        native_observation = features.issuperset(EVIDENCE_DELIVERY["observation"])
        native_health_transition = health_handoff and features.issuperset(EVIDENCE_DELIVERY["transition"])
        native_poll = (
            not shutdown and previous_wait_seconds is not None and features.issuperset(EVIDENCE_DELIVERY["poll_cursor"])
        )
        if native_observation:
            observation: dict[str, object] = {"cursor": self._consumer_totals}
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
            if "repair" in send:
                batch_request["recover_store"] = True
        if "select" in send:
            batch_request["recover_store"] = True
            if self._health_clear():
                candidate = attempted is not None
                generation = attempted is not None and attempted[1] is not None
                wait_feature = _SCHEDULING["shutdown"][int(candidate)][int(generation)]
                if wait_feature is not None and wait_feature in features:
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
        if shutdown:
            # Once sent, even an unbound flush needs a confirmed page.
            self._consumer_quiesced = False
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
        batch = _decode_batch(output)
        if batch is None:
            self.failures += 1
            return False, None
        pages, count, more, failed, decoded = batch
        failure = decoded.get("failure")
        self.last_failure = failure if isinstance(failure, str) else None
        if resident_owns_recovery:
            self._pending_store_fatal = None
            self._store_fatal_ack = None
        elif native_health_transition:
            if not self._apply_health_transition(decoded, deadline_monotonic, native_health, ack, check):
                # A partial transition cannot certify retirement or advance the cursor.
                self.failures += 1
                if shutdown:
                    self._consumer_quiesced = False
                return more, None
        else:
            fatal = decoded.get("store_fatal")
            if isinstance(fatal, dict):
                identifier = fatal.get("id")
                if health_handoff and isinstance(identifier, str):
                    self._pending_store_fatal = (cast(str, decoded["epoch"]), identifier)
                self._recover_writer_store(decoded, fatal, deadline_monotonic, health_handoff, native_health, check)
            self._apply_legacy_health_reply(decoded, ack, check)
        next_wait_seconds = None
        status = decoded.get("consumer")
        if native_observation:
            observed = decoded.get("observation")
            if not isinstance(observed, dict) or not self._apply_observation(observed):
                self.failures += 1
                return more, None
            if native_poll:
                wait = observed.get("next_wait_seconds")
                if isinstance(wait, float) and 0 <= wait <= max(_IDLE_INTERVAL_MAX_SECONDS, self._interval_seconds):
                    next_wait_seconds = wait
            if requires_consumer_proof:
                return more, next_wait_seconds
            source = "page"
            counted = observed.get("quiesced") is not False
        else:
            sources = _RETIREMENT["source"][int(attempted is not None)][int(consumer is not None)]
            source = sources[int("consumer" in decoded)]
            epoch = decoded.get("epoch")
            if source == "consumer":
                counted = isinstance(status, dict) and self._observe_native_totals(
                    epoch, status.get("totals"), request_deadline
                )
            else:
                self.pages += pages
                self.records += count
                self.failures += int(failed)
                if "native_totals" in decoded:
                    counted = self._observe_native_totals(epoch, decoded["native_totals"], request_deadline)
                else:
                    previous = self._consumer_totals
                    same_epoch = previous is not None and previous["epoch"] == epoch
                    nonzero = previous is not None and any(cast(dict[str, int], previous["totals"]).values())
                    counted = _RETIREMENT["omitted_totals"][int(same_epoch)][int(nonzero)]
        if shutdown:
            facts = {
                "counted": counted,
                "unopposed": "legacy_quiesced" not in decoded or decoded["legacy_quiesced"] is True,
                "quiet": isinstance(status, dict) and status.get("quiesced") is True,
                "legacy_quiet": decoded.get("legacy_quiesced") is True,
                "complete": not more,
                "healthy": not failed and decoded.get("store_fatal") is None,
            }
            self._consumer_quiesced = all(facts[name] for name in _RETIREMENT["proof"][source])
        return more, next_wait_seconds

    def _apply_health_transition(
        self,
        reply: dict[str, object],
        deadline: float | None,
        native_health: bool,
        ack: tuple[str, str] | None,
        check: tuple[str, str] | None,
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
            if not isinstance(fatal, dict) or identifier is None or fatal.get("id") != identifier:
                return False
            if not self._recover_writer_store(reply, fatal, deadline, True, native_health, check):
                return False
        self._pending_store_fatal = (epoch, identifier) if identifier is not None else None
        if clear_ack and self._store_fatal_ack == ack:
            self._store_fatal_ack = None
        return True

    def _apply_legacy_health_reply(
        self, reply: dict[str, object], ack: tuple[str, str] | None, check: tuple[str, str] | None
    ) -> None:
        epoch, acknowledged = reply.get("epoch"), reply.get("store_fatal_ack")
        pending = self._pending_store_fatal
        facts = {
            "pending_epoch_changed": pending is not None and epoch != pending[0],
            "pending_checked": pending == check,
            "check_confirmed": (epoch, acknowledged) == check,
            "pending_sent": pending == ack,
            "ack_current": ack is not None and self._store_fatal_ack == ack,
            "ack_epoch_changed": ack is not None and epoch != ack[0],
            "ack_confirmed": (epoch, acknowledged) == ack,
        }
        clear = {
            cursor
            for cursor, alternatives in EVIDENCE_DELIVERY["legacy_clear"].items()
            if any(all(facts[name] for name in rule) for rule in alternatives)
        }
        if "pending" in clear:
            self._pending_store_fatal = None
        if "ack" in clear:
            self._store_fatal_ack = None

    def _apply_observation(self, value: object) -> bool:
        if not isinstance(value, dict) or not _matches_variant(
            value, _WIRE["observation"], optional=_WIRE["optional"], nullable=_WIRE["nullable"], extensible=True
        ):
            return False
        if value.get("cursor") is not None:
            self._consumer_totals = value["cursor"]
        delta = value["delta"]
        self.pages += delta["pages"]
        self.records += delta["records"]
        self.failures += delta["failures"]
        if value.get("quiesced") is not None:
            self._consumer_quiesced = value["quiesced"]
        return True

    def _observe_native_totals(self, epoch: object, raw_totals: object, deadline: float) -> bool:
        from .mdm.runtime_request import runtime_answer

        current = {"epoch": epoch, "totals": raw_totals}
        if not _matches_variant(current, _WIRE["cursor"]):
            return False
        previous = self._consumer_totals
        if previous == current:
            return True
        if previous is None:
            return self._apply_observation({"cursor": current, "delta": raw_totals})
        reply = runtime_answer(
            "native-hook-evidence-cursor-v1",
            "hook-edge-handoff",
            {"evidence_cursor": {"previous": previous, "current": current}},
            deadline=deadline,
            bounded_input=True,
            output_limit=8192,
            allow_bundled_helper=True,
        )
        return (
            isinstance(reply, dict)
            and reply.get("cursor") == current
            and reply.get("quiesced") is None
            and self._apply_observation(reply)
        )

    def _consumer_publication(self) -> tuple[int, str] | None:
        reader = getattr(self._host.policy_snapshot_publisher, "direct_evidence_consumer", None)
        return cast("tuple[int, str] | None", reader()) if callable(reader) else None

    def _consumer_attempt(self) -> tuple[str, int | None] | None:
        reader = getattr(self._host.policy_snapshot_publisher, "direct_evidence_consumer_attempt", None)
        return cast("tuple[str, int | None] | None", reader()) if callable(reader) else None

    def _recover_writer_store(
        self,
        reply: dict[str, object],
        fatal: dict[str, object],
        deadline: float | None,
        handoff: bool,
        native: bool,
        check: tuple[str, str] | None,
    ) -> bool:
        epoch = cast(str, reply["epoch"])
        identifier = fatal.get("id") if handoff else None
        cursor = (epoch, identifier) if isinstance(identifier, str) else None
        if handoff and cursor is None:
            return False
        action = projected_route(
            EVIDENCE_DELIVERY["writer_repair"],
            {},
            {
                "$handoff": handoff,
                "$acknowledged": cursor == self._store_fatal_ack,
                "$native": native,
                "$confirmed": check == cursor and reply.get("store_fatal_repair") == identifier,
            },
        )
        if action == "skip" or action is None:
            return False
        if deadline is not None and time.monotonic() >= deadline:
            return True
        with suppress(Exception):
            writer = self._host.activity_writer
            if action == "stats":
                stats = getattr(writer, "stats", None)
                if callable(stats):
                    stats()
            else:
                recover = getattr(writer, "recover_drain_store_fatal", None)
                if callable(recover):
                    if action == "repair":
                        recover(fatal, accept_healthy=False)
                    elif action == "repair_and_ack" and recover(fatal) == identifier:
                        self._store_fatal_ack = cursor
        return True

    def _runtime_features(self, executable: Path) -> frozenset[str]:
        status = getattr(self._host.policy_snapshot_publisher, "_last_runtime_status", None)
        identity = getattr(status, "identity", None)
        capabilities = getattr(status, "capabilities", None)
        if getattr(identity, "path", None) != executable:
            return frozenset()
        return frozenset(getattr(capabilities, "features", ()))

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
                action = _SCHEDULING["poll"][int(more)][int(native_wait is not None)][int(self.records != records)]
                if action == "immediate":
                    wait_seconds = self._interval_seconds
                    continue
                if action == "supplied":
                    assert native_wait is not None
                    wait_seconds = native_wait
                elif action == "reset":
                    wait_seconds = self._interval_seconds
                elif action == "backoff":
                    wait_seconds = min(
                        max(wait_seconds * _IDLE_MULTIPLIER, self._interval_seconds),
                        max(_IDLE_INTERVAL_MAX_SECONDS, self._interval_seconds),
                    )
                self._stop.wait(wait_seconds)

    def _health_clear(self) -> bool:
        pending, ack = self._pending_store_fatal is not None, self._store_fatal_ack is not None
        return bool(_SCHEDULING["health_clear"][int(pending)][int(ack)])

    def _resident_schedules_observation(self) -> bool:
        # Check publication on every wake so a downgrade or changed owner
        # resumes compatibility polling. Shutdown still requests a final proof.
        if not self._health_clear():
            return False
        row = _SCHEDULING["background"][int(self._consumer_attempt() is not None)]
        if not any(row) or not row[int(self._consumer_publication() is not None)]:
            return False
        reader = getattr(self._host.policy_snapshot_publisher, "current_runtime_status", None)
        status = reader() if callable(reader) else None
        capabilities = getattr(status, "capabilities", None)
        features = getattr(capabilities, "features", ())
        return frozenset(features).issuperset(EVIDENCE_DELIVERY["scheduled"])


__all__ = [
    "EVIDENCE_BATCH_FEATURE",
    "EVIDENCE_CONSUMER_FEATURE",
    "EVIDENCE_HEALTH_FEATURE",
    "EVIDENCE_SCHEDULED_RECOVERY_FEATURE",
    "EVIDENCE_SHUTDOWN_RECOVERY_FEATURE",
    "WINDOWS_EVIDENCE_CONSUMER_FEATURE",
    "ResidentEvidenceDrain",
]
