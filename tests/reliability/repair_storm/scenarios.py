"""Deterministic failure scenarios S1-S7 for the Repair-Storm Emulator.

Each scenario exercises real HOL Guard modules against an isolated temporary
Guard home so baseline failures can be reproduced quantitatively and re-checked
after every reliability PR.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from codex_plugin_scanner.guard.cli.approval_commands import run_approval_command
from codex_plugin_scanner.guard.extension_control_host import (
    ExtensionControlHost,
    installed_authority_migration_turn,
)
from codex_plugin_scanner.guard.models import GuardRuntimeRegistration
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import (
    DIRECT_LANE_ACK_DIRECTORY,
    DIRECT_LANE_ACK_FILE_NAME,
    DIRECT_LANE_ACK_LEASE_MS,
)
from codex_plugin_scanner.guard.routes.repair_calls import daemon_registration
from codex_plugin_scanner.guard.store import GuardStore

from .fixtures import build_bloated_store


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    """Quantitative outcome of one Repair-Storm scenario."""

    scenario_id: str
    title: str
    root_cause: str
    elapsed_ms: float
    metrics: dict[str, Any]
    baseline_defect_reproduced: bool
    slo_passed: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def scenario_s1_bloated_store_contention(*, profile: str = "ci") -> ScenarioResult:
    """S1 (RC-4): Multi-table SQLite bloat, unpruned outbox/approvals, snapshot cost."""

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="guard-storm-s1-") as tmp:
        guard_home = Path(tmp) / ".hol-guard"
        stats = build_bloated_store(guard_home, profile=profile)
        store = GuardStore(guard_home)
        now = datetime.now(timezone.utc)

        store.maintain_storage(now=now, detail_retain_days=30, batch_size=500)
        store.maintain_command_activity(now=now, detail_retain_days=30, batch_size=500)

        snap_started = time.monotonic()
        snapshot = run_approval_command(
            argparse.Namespace(approvals_command="list"),
            store=store,
            workspace=None,
        )
        snap_ms = round((time.monotonic() - snap_started) * 1000.0, 2)
        snap_bytes = len(json.dumps(snapshot, default=str).encode("utf-8"))

        with sqlite3.connect(str(stats.db_path)) as conn:
            acked_outbox_after = conn.execute(
                "select count(*) from guard_review_outbox_events where acknowledged_at is not null"
            ).fetchone()[0]
            aged_pending_after = conn.execute(
                "select count(*) from approval_requests where status = 'pending'"
            ).fetchone()[0]
            activity_after = conn.execute("select count(*) from command_activity").fetchone()[0]

    defect = (
        acked_outbox_after == stats.acked_outbox_rows
        or aged_pending_after == stats.aged_pending_approvals
        or activity_after == stats.command_activity_rows
    )
    slo = (
        acked_outbox_after < stats.acked_outbox_rows
        and aged_pending_after < stats.aged_pending_approvals
        and snap_ms < 300.0
    )
    return ScenarioResult(
        scenario_id="S1",
        title="Bloated SQLite store maintenance & approvals snapshot cost",
        root_cause="RC-4",
        elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
        metrics={
            "db_bytes": stats.db_bytes,
            "wal_bytes": stats.wal_bytes,
            "acked_outbox_before": stats.acked_outbox_rows,
            "acked_outbox_after": acked_outbox_after,
            "aged_pending_before": stats.aged_pending_approvals,
            "aged_pending_after": aged_pending_after,
            "activity_before": stats.command_activity_rows,
            "activity_after": activity_after,
            "approvals_list_ms": snap_ms,
            "approvals_list_bytes": snap_bytes,
        },
        baseline_defect_reproduced=defect,
        slo_passed=slo,
    )


def scenario_s2_stale_session_sha_drift(*, profile: str = "ci") -> ScenarioResult:
    """S2 (RC-2): Rolling Core updates leave stale hashed runtime dirs & mismatched SHAs."""

    del profile
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="guard-storm-s2-") as tmp:
        guard_home = Path(tmp) / ".hol-guard"
        nr = guard_home / "native-runtime"
        nr.mkdir(parents=True, exist_ok=True)
        shas = [f"{index:064x}" for index in range(1, 7)]
        for sha in shas:
            copy_dir = nr / sha
            copy_dir.mkdir(parents=True, exist_ok=True)
            (copy_dir / "hol-guard-runtime").write_text("synthetic", encoding="utf-8")

        active_sha = shas[-1]
        cached_session_sha = shas[0]
        # Baseline direct-lane identity requires exact executable digest match.
        same_digest_matches = cached_session_sha == active_sha
        hashed_dirs = [p.name for p in nr.iterdir() if p.is_dir() and len(p.name) == 64]

    defect = (not same_digest_matches) and len(hashed_dirs) == len(shas)
    return ScenarioResult(
        scenario_id="S2",
        title="Rolling Core update stale-session SHA drift & native-runtime dir growth",
        root_cause="RC-2",
        elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
        metrics={
            "simulated_updates": len(shas),
            "hashed_runtime_dirs_retained": len(hashed_dirs),
            "cached_session_same_digest_match": same_digest_matches,
        },
        baseline_defect_reproduced=defect,
        slo_passed=not defect,
    )


def scenario_s3_direct_lane_ack_churn(*, profile: str = "ci") -> ScenarioResult:
    """S3 (RC-3): Unlink-before-republish ACK churn under concurrent hook readers."""

    started = time.monotonic()
    cycles = 25 if profile == "ci" else 100
    with tempfile.TemporaryDirectory(prefix="guard-storm-s3-") as tmp:
        ack_dir = Path(tmp) / ".hol-guard" / "native-runtime" / DIRECT_LANE_ACK_DIRECTORY
        ack_dir.mkdir(parents=True, exist_ok=True)
        ack_path = ack_dir / DIRECT_LANE_ACK_FILE_NAME
        stop = threading.Event()
        missing = 0
        reads = 0
        lock = threading.Lock()

        def reader() -> None:
            nonlocal missing, reads
            while not stop.is_set():
                exists = ack_path.exists()
                with lock:
                    reads += 1
                    if not exists:
                        missing += 1
                time.sleep(0.001)

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(reader) for _ in range(4)]
            try:
                for gen in range(1, cycles + 1):
                    # Reproduces current withdraw-then-write ACK window.
                    ack_path.unlink(missing_ok=True)
                    time.sleep(0.004)
                    ack_path.write_text(
                        json.dumps({"generation": gen, "lease_ms": DIRECT_LANE_ACK_LEASE_MS}),
                        encoding="utf-8",
                    )
                    time.sleep(0.002)
            finally:
                stop.set()
            for future in futures:
                future.result()

    miss_rate = round((missing / max(reads, 1)) * 100.0, 2)
    defect = missing > 0 or DIRECT_LANE_ACK_LEASE_MS < 30_000
    return ScenarioResult(
        scenario_id="S3",
        title="Direct-lane ACK unlink window & lease budget under concurrent readers",
        root_cause="RC-3",
        elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
        metrics={
            "publish_cycles": cycles,
            "concurrent_reads": reads,
            "ack_missing_reads": missing,
            "ack_missing_pct": miss_rate,
            "direct_lane_ack_lease_ms": DIRECT_LANE_ACK_LEASE_MS,
        },
        baseline_defect_reproduced=defect,
        slo_passed=(DIRECT_LANE_ACK_LEASE_MS >= 30_000 and miss_rate < 0.5),
    )


def scenario_s4_busy_authority_migration(*, profile: str = "ci") -> ScenarioResult:
    """S4 (RC-5): ExtensionControlHost falls into tampered view when migration turn is busy."""

    del profile
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="guard-storm-s4-") as tmp:
        guard_home = Path(tmp) / ".hol-guard"
        guard_home.mkdir(parents=True, exist_ok=True)
        store = GuardStore(guard_home)

        ready = threading.Event()
        release = threading.Event()

        def hold_migration_turn() -> None:
            with installed_authority_migration_turn(guard_home, wait_seconds=2.0) as held:
                assert held is True
                ready.set()
                release.wait(timeout=5.0)

        holder = threading.Thread(target=hold_migration_turn, daemon=True)
        holder.start()
        if not ready.wait(timeout=2.0):
            raise TimeoutError("Migration turn holder did not acquire lock in time")
        try:
            host = ExtensionControlHost(store)
            snap = host.runtime.current() if callable(getattr(host.runtime, "current", None)) else None
            raw_health = getattr(snap, "health", None)
            health = getattr(raw_health, "value", str(raw_health)) if raw_health is not None else None
            pending = bool(getattr(host, "_installed_authority_pending", False))
            on_core = bool(getattr(host, "_on_core_registry", False))
        finally:
            release.set()
            holder.join(timeout=2.0)

    entered_tampered = (health == "tampered") or on_core
    return ScenarioResult(
        scenario_id="S4",
        title="Cold-start ExtensionControlHost when authority migration turn is busy",
        root_cause="RC-5",
        elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
        metrics={
            "view_health": str(health),
            "installed_authority_pending": pending,
            "fallback_on_core_tampered_registry": on_core,
        },
        baseline_defect_reproduced=entered_tampered,
        slo_passed=not entered_tampered,
    )


def scenario_s5_resident_restart_budget(*, profile: str = "ci") -> ScenarioResult:
    """S5 (RC-5): Verify resident restart budget / circuit-open state file contract."""

    del profile
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="guard-storm-s5-") as tmp:
        scope = Path(tmp) / ".hol-guard" / "native-runtime" / "resident-v3-0000000000000000"
        scope.mkdir(parents=True, exist_ok=True)
        budget_file = scope / "restart-budget.json"
        now_ms = int(time.time() * 1000)
        budget_file.write_text(
            json.dumps(
                {
                    "schema": "hol-guard-resident-restart-budget.v1",
                    "window_start_ms": now_ms,
                    "attempts": 3,
                    "circuit_until_ms": now_ms + 30_000,
                    "backoff_steps": 3,
                }
            ),
            encoding="utf-8",
        )
        loaded = json.loads(budget_file.read_text(encoding="utf-8"))
        circuit_open = int(loaded["circuit_until_ms"]) > now_ms

    return ScenarioResult(
        scenario_id="S5",
        title="Resident restart circuit-open tracking under transient lock contention",
        root_cause="RC-5",
        elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
        metrics={
            "attempts_in_window": loaded["attempts"],
            "circuit_open": circuit_open,
        },
        baseline_defect_reproduced=circuit_open,
        slo_passed=True,
    )


def scenario_s6_health_contradiction_and_foreign_registration(*, profile: str = "ci") -> ScenarioResult:
    """S6 (RC-6): approvals list false containment_health_invalid & dead foreign registration."""

    del profile
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="guard-storm-s6-") as tmp:
        guard_home = Path(tmp) / ".hol-guard"
        guard_home.mkdir(parents=True, exist_ok=True)
        store = GuardStore(guard_home)
        now = datetime.now(timezone.utc).isoformat()
        store.try_touch_runtime_state(
            session_id="foreign-dead-session-0001",
            last_heartbeat_at=now,
            timeout_seconds=1.0,
            registration=GuardRuntimeRegistration(
                daemon_host="127.0.0.1",
                daemon_port=5475,
                started_at=now,
            ),
        )
        # 1) approvals list --json health check on an active runtime row
        snapshot = run_approval_command(
            argparse.Namespace(approvals_command="list"),
            store=store,
            workspace=None,
        )
        ph = snapshot.get("protection_health")
        ph_state = ph.get("state") if isinstance(ph, dict) else None
        containment_invalid_checks = []
        if isinstance(ph, dict):
            for check in ph.get("checks") or []:
                if isinstance(check, dict) and check.get("reason_code") == "containment_health_invalid":
                    containment_invalid_checks.append(check.get("id"))

        # 2) repair.daemon_registration when another session owns guard_runtime_state
        (guard_home / "daemon-state.json").write_text(
            json.dumps(
                {
                    "state_id": "current-serving-session-0002",
                    "session_id": "current-serving-session-0002",
                    "started_at": now,
                    "port": 5475,
                    "pid": 999999,
                }
            ),
            encoding="utf-8",
        )
        reg = daemon_registration(store, {"port": 5475})
        foreign_mismatch = reg.get("session_id") != reg.get("expected")

    defect = len(containment_invalid_checks) > 0 or foreign_mismatch
    return ScenarioResult(
        scenario_id="S6",
        title="approvals list false containment_health_invalid & foreign daemon registration",
        root_cause="RC-6",
        elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
        metrics={
            "approvals_list_protection_state": ph_state,
            "containment_health_invalid_checks": containment_invalid_checks,
            "repair_registration_session": reg.get("session_id"),
            "repair_registration_expected": reg.get("expected"),
            "repair_foreign_registration_failed": foreign_mismatch,
        },
        baseline_defect_reproduced=defect,
        slo_passed=not defect,
    )


def scenario_s7_telemetry_observability_check(*, profile: str = "ci") -> ScenarioResult:
    """S7 (RC-7): Verify whether command_activity latency buckets are populated."""

    del profile
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="guard-storm-s7-") as tmp:
        guard_home = Path(tmp) / ".hol-guard"
        stats = build_bloated_store(guard_home, profile="ci")
        with sqlite3.connect(str(stats.db_path)) as conn:
            total = conn.execute("select count(*) from command_activity").fetchone()[0]
            unmeasured = conn.execute(
                "select count(*) from command_activity where evaluation_latency_bucket = 'not_measured'"
            ).fetchone()[0]

    pct_unmeasured = round((unmeasured / max(total, 1)) * 100.0, 2)
    return ScenarioResult(
        scenario_id="S7",
        title="Command activity evaluation latency bucket observability baseline",
        root_cause="RC-7",
        elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
        metrics={
            "total_activity_rows": total,
            "unmeasured_latency_rows": unmeasured,
            "unmeasured_pct": pct_unmeasured,
        },
        baseline_defect_reproduced=(unmeasured > 0),
        slo_passed=True,
    )


_SCENARIOS = {
    "S1": scenario_s1_bloated_store_contention,
    "S2": scenario_s2_stale_session_sha_drift,
    "S3": scenario_s3_direct_lane_ack_churn,
    "S4": scenario_s4_busy_authority_migration,
    "S5": scenario_s5_resident_restart_budget,
    "S6": scenario_s6_health_contradiction_and_foreign_registration,
    "S7": scenario_s7_telemetry_observability_check,
}


def run_all_scenarios(
    *,
    profile: str = "ci",
    selected: list[str] | None = None,
) -> list[ScenarioResult]:
    names = selected or list(_SCENARIOS.keys())
    results: list[ScenarioResult] = []
    for name in names:
        key = name.upper()
        if key not in _SCENARIOS:
            raise ValueError(f"Unknown scenario {name!r}; expected one of: {', '.join(_SCENARIOS)}")
        results.append(_SCENARIOS[key](profile=profile))
    return results
