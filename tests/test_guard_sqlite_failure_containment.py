from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import store_connection_schema, store_storage_gate
from codex_plugin_scanner.guard.local_cli_trust import utc_now
from codex_plugin_scanner.guard.review_event_wake import review_event_wake_signal
from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
from codex_plugin_scanner.guard.store import GuardStore
from tests.guard_sqlite_recovery_support import quarantined_databases, read_runtime_row, use_legacy_recovery


def test_native_recovery_schema_matches_the_empty_store(tmp_path: Path) -> None:
    from contextlib import closing

    from scripts.generate_sqlite_recovery_schema import (
        export_recovery_schema,
        read_recovery_schema_files,
        recovery_schema_files,
    )

    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    with store._stage_replacement_schema() as staged, closing(sqlite3.connect(staged)) as connection:  # pyright: ignore[reportPrivateUsage]
        assert read_recovery_schema_files() == recovery_schema_files(export_recovery_schema(connection))


@pytest.mark.parametrize("native_schema", [False, True])
@pytest.mark.parametrize("lost_reply", [False, True])
def test_recovery_only_stages_a_python_schema_for_older_runtimes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_schema: bool, lost_reply: bool
) -> None:
    from codex_plugin_scanner.guard.mdm import runtime_request
    from codex_plugin_scanner.guard.sqlite_recovery import recover_sqlite_store_natively

    staged = tmp_path / "replacement.db"
    other_scratch = tmp_path / "sqlite-recovery-other"
    other_scratch.mkdir()

    @contextmanager
    def stage() -> Iterator[Path]:
        assert not native_schema
        staged.touch()
        try:
            yield staged
        finally:
            staged.unlink()

    def answer(
        feature: str, command: str, request: runtime_request.RequestWithFeatures, **kwargs: object
    ) -> dict[str, object] | None:
        assert (feature, command) == ("native-sqlite-store-probe-v1", "sqlite-store-probe")
        features = ("native-sqlite-store-recovery-v1",)
        if native_schema:
            features += ("native-sqlite-store-recovery-schema-v1",)
        payload = request.build(features)
        assert isinstance(payload, dict)
        assert payload["expected_stamp"] == (1, 2, 3, 4)
        if native_schema:
            assert payload["op"] == "quarantine_fresh"
            native_staged = Path(str(payload["staged"]))
            assert native_staged.name == "guard.db"
            assert native_staged.parent.parent.resolve() == tmp_path.resolve()
            assert native_staged.parent.is_dir()
            assert not native_staged.exists()
            # The subprocess may leave partial output behind when it times out.
            native_staged.write_bytes(b"native schema")
        else:
            assert payload["op"] == "quarantine"
            assert payload["staged"] == str(staged)
            assert staged.is_file()
        return None if lost_reply else {"status": "installed"}

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    assert recover_sqlite_store_natively(tmp_path, "quarantine-id", {}, (1, 2, 3, 4), stage) == (
        True,
        None if lost_reply else {"status": "installed"},
    )
    assert list(tmp_path.iterdir()) == [other_scratch]


def _corrupt_store(path: Path) -> bytes:
    corrupt_bytes = b"not-a-sqlite-database\x00guard-recovery-fixture"
    path.write_bytes(corrupt_bytes)
    return corrupt_bytes


def _main_quarantined_databases(guard_home: Path) -> list[Path]:
    return [
        path
        for path in quarantined_databases(guard_home)
        if not path.name.endswith("-wal") and not path.name.endswith("-shm")
    ]


@pytest.fixture
def legacy_recovery_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    use_legacy_recovery(monkeypatch)


@pytest.mark.parametrize("exclusive", [False, True])
def test_storage_gate_defers_during_interrupted_native_quarantine(tmp_path: Path, exclusive: bool) -> None:
    pending = tmp_path / "guard.db.quarantine-pending"
    pending.touch()

    with (
        pytest.raises(BlockingIOError, match="quarantine is pending"),
        store_storage_gate.hold_storage_gate(tmp_path, exclusive=exclusive),
    ):
        pytest.fail("the store opened with a pending quarantine")
    with store_storage_gate.try_hold_storage_gate(tmp_path, exclusive=exclusive) as held:
        assert not held

    pending.unlink()
    with store_storage_gate.try_hold_storage_gate(tmp_path, exclusive=exclusive) as held:
        assert held


def test_store_access_lets_native_recovery_resolve_its_journal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    pending = store.guard_home / "guard.db.quarantine-pending"
    pending.touch()
    resumed = []

    def resume(guard_home: Path) -> dict[str, object]:
        resumed.append(guard_home)
        pending.unlink()
        return {"status": "ready"}

    monkeypatch.setattr(store_connection_schema, "resume_interrupted_sqlite_recovery", resume)
    with store._connect() as connection:
        assert connection.execute("pragma quick_check").fetchone()[0] == "ok"
    assert resumed == [store.guard_home]


@pytest.mark.parametrize("journal", [None, "committed", "uncommitted"])
def test_evidence_recovery_owns_staging_without_blocking_journal_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, journal: str | None
) -> None:
    from codex_plugin_scanner.guard import sqlite_connection_cache
    from codex_plugin_scanner.guard.mdm import runtime_request
    from codex_plugin_scanner.guard.sqlite_recovery import recover_sqlite_evidence_notice

    pending = tmp_path / "guard.db.quarantine-pending"
    if journal is not None:
        pending.touch()
    closed: list[Path] = []
    deadlines: list[object] = []
    fixture_identity = str(tmp_path / "guard.db")
    observed_identity = "observed-store"

    def answer(
        feature: str, command: str, request: runtime_request.RequestWithFeatures, **kwargs: object
    ) -> dict[str, object] | None:
        assert (feature, command) == ("native-sqlite-store-probe-v1", "sqlite-store-probe")
        deadlines.append(kwargs["deadline"])
        payload = request.build(("native-sqlite-evidence-recovery-v1",))
        assert isinstance(payload, dict)
        assert payload["op"] == "recover_evidence"
        assert payload["evidence_recovery"] == {
            "code": "native_guard_store_sqlite_corrupt",
            "store_key": fixture_identity if len(deadlines) == 1 else observed_identity,
            "accept_healthy": True,
        }
        assert closed == [tmp_path / "guard.db"] * len(deadlines)
        if pending.exists():
            assert payload.get("staged") is None
            pending.unlink()
            if journal == "uncommitted":
                return {"status": "staging_required", "store_key": observed_identity}
            return {"status": "reinitialized"}
        staged = Path(str(payload["staged"]))
        assert staged.parent.parent == tmp_path
        assert staged.parent.name.startswith("sqlite-recovery-")
        staged.write_bytes(b"partial staging after a timeout")
        if journal == "uncommitted":
            return {"status": "reinitialized"}
        return None

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    monkeypatch.setattr(sqlite_connection_cache, "close_idle_store_connections", closed.append)
    corruption_code = "native_guard_store_sqlite_corrupt"
    result = recover_sqlite_evidence_notice(tmp_path, corruption_code, fixture_identity, accept_healthy=True)
    assert result == (True, {"status": "reinitialized"} if journal is not None else None)
    assert len(deadlines) == (2 if journal == "uncommitted" else 1)
    assert all(deadline == deadlines[0] for deadline in deadlines)
    assert not pending.exists()
    assert list(tmp_path.glob("sqlite-recovery-*")) == []


def test_native_evidence_recovery_takes_scratch_even_with_a_pending_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import sqlite_connection_cache
    from codex_plugin_scanner.guard.mdm import runtime_request
    from codex_plugin_scanner.guard.sqlite_recovery import recover_sqlite_evidence_notice

    (tmp_path / "guard.db.quarantine-pending").touch()
    closed: list[Path] = []

    def answer(_feature: str, _command: str, request: runtime_request.RequestWithFeatures, **_kwargs: object) -> None:
        payload = request.build(("native-sqlite-evidence-recovery-v1", "native-sqlite-evidence-recovery-scratch-v1"))
        assert isinstance(payload, dict)
        assert payload["op"] == "recover_evidence_with_scratch"
        assert closed == [tmp_path / "guard.db"]
        scratch = Path(str(payload["staged"]))
        assert scratch.parent == tmp_path
        (scratch / "guard.db").touch()

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    monkeypatch.setattr(sqlite_connection_cache, "close_idle_store_connections", closed.append)
    assert recover_sqlite_evidence_notice(
        tmp_path, "native_guard_store_sqlite_corrupt", "known-store", accept_healthy=True
    ) == (True, None)
    assert list(tmp_path.glob("sqlite-recovery-*")) == []


def test_lost_evidence_recovery_reply_wakes_review_without_acknowledging_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import sqlite_recovery

    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    wake = review_event_wake_signal(store.path)
    before = wake.generation()
    monkeypatch.setattr(sqlite_recovery, "recover_sqlite_evidence_notice", lambda *args, **kwargs: (True, None))

    assert not sqlite_recovery.apply_sqlite_evidence_recovery(
        store, store.guard_home, "native_guard_store_sqlite_corrupt", None, accept_healthy=False
    )
    assert wake.generation() == before + 1


@pytest.mark.parametrize("replaced", [False, True])
def test_native_recovery_reconciles_a_lost_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replaced: bool
) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    original = _corrupt_store(store.path)
    quarantined = tmp_path / "quarantined.db"
    wake = review_event_wake_signal(store.path)
    before = wake.generation()
    resumed = []

    # Closing the last idle WAL connection can update the main database's mtime.
    expected_mtime_ns = store.path.stat().st_mtime_ns - 1_000_000_000
    close_idle = store_connection_schema.close_idle_store_connections

    def close_with_checkpoint(path: Path) -> None:
        assert path == store.path
        with store_storage_gate.try_hold_storage_gate(store.guard_home, exclusive=True) as held:
            assert not held
        close_idle(path)
        os.utime(store.path, ns=(expected_mtime_ns, expected_mtime_ns))

    def recover(*args: object) -> tuple[bool, None]:
        stamp = args[3]
        assert isinstance(stamp, tuple)
        assert stamp[3] == store.path.stat().st_mtime_ns == expected_mtime_ns
        if replaced:
            with store._stage_replacement_schema() as staged:
                store.path.rename(quarantined)
                staged.rename(store.path)
        return True, None

    def resume(home: Path) -> dict[str, object]:
        resumed.append(home)
        return {"status": "ready"}

    monkeypatch.setattr(store_connection_schema, "close_idle_store_connections", close_with_checkpoint)
    monkeypatch.setattr(store_connection_schema, "recover_sqlite_store_natively", recover)
    monkeypatch.setattr(store_connection_schema, "resume_interrupted_sqlite_recovery", resume)

    assert store._recover_fatal_sqlite_store(sqlite3.DatabaseError("file is not a database")) is replaced
    assert resumed == [store.guard_home]
    if replaced:
        assert store._last_sqlite_recovery == "replaced"
        assert wake.generation() == before + 1
        assert quarantined.read_bytes() == original
        with store._connect() as connection:
            assert connection.execute("pragma quick_check").fetchone()[0] == "ok"
    else:
        assert store.path.read_bytes() == original
        assert wake.generation() == before


def test_store_startup_quarantines_corruption_and_recovers(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard"
    guard_home.mkdir()
    corrupt_bytes = _corrupt_store(guard_home / "guard.db")

    store = GuardStore(guard_home, prime_policy_integrity=False)

    quarantined = quarantined_databases(guard_home)
    assert len(quarantined) == 1
    assert quarantined[0].read_bytes() == corrupt_bytes
    with sqlite3.connect(store.path) as connection:
        assert connection.execute("pragma quick_check").fetchone() == ("ok",)


def test_replacement_schema_prepares_a_single_file_beside_an_unusable_store(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    corrupt_bytes = _corrupt_store(store.path)

    with store._stage_replacement_schema() as staged:
        assert store.path.read_bytes() == corrupt_bytes
        assert list(staged.parent.iterdir()) == [staged]
        if os.name == "posix":
            assert staged.stat().st_mode & 0o077 == 0
        with sqlite3.connect(staged) as connection:
            assert connection.execute("pragma quick_check").fetchone() == ("ok",)
            assert connection.execute("pragma auto_vacuum").fetchone() == (2,)
            assert connection.execute("select count(*) from approval_requests").fetchone() == (0,)
            assert connection.execute("select count(*) from schema_migrations").fetchone()[0] > 0
    assert not staged.exists()
    assert store.path.read_bytes() == corrupt_bytes


def test_daemon_managed_startup_quarantines_corruption(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard"
    guard_home.mkdir()
    _corrupt_store(guard_home / "guard.db")

    store = GuardStore(
        guard_home,
        prime_policy_integrity=False,
        daemon_managed_schema=True,
    )

    assert len(quarantined_databases(guard_home)) == 1
    with sqlite3.connect(store.path) as connection:
        assert connection.execute("pragma quick_check").fetchone() == ("ok",)


def test_live_store_recovers_after_fatal_sqlite_error(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home, prime_policy_integrity=False)
    corrupt_bytes = _corrupt_store(store.path)

    assert read_runtime_row(store) is None

    with sqlite3.connect(store.path) as connection:
        assert connection.execute("pragma quick_check").fetchone() == ("ok",)
    quarantined = quarantined_databases(guard_home)
    assert len(quarantined) == 1
    assert quarantined[0].read_bytes() == corrupt_bytes


def test_concurrent_startup_performs_one_recovery(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard"
    guard_home.mkdir()
    _corrupt_store(guard_home / "guard.db")

    def open_store(_index: int) -> bool:
        store = GuardStore(guard_home, prime_policy_integrity=False)
        with sqlite3.connect(store.path) as connection:
            return connection.execute("pragma quick_check").fetchone() == ("ok",)

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(open_store, range(16)))

    assert all(results)
    assert len(quarantined_databases(guard_home)) == 1


def test_lock_contention_does_not_quarantine_healthy_store(tmp_path: Path) -> None:
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home, prime_policy_integrity=False)
    writer = sqlite3.connect(store.path, timeout=0.1)
    writer.execute("begin exclusive")
    try:
        assert store._is_fatal_sqlite_error(sqlite3.OperationalError("database is locked")) is False
    finally:
        writer.rollback()
        writer.close()

    assert quarantined_databases(guard_home) == []


@pytest.mark.parametrize(
    "message",
    [
        "database disk image is malformed",
        "database corruption at line 1",
        "file is not a database",
    ],
)
def test_fatal_storage_errors_are_recognized(message: str) -> None:
    assert GuardStore._is_fatal_sqlite_error(sqlite3.DatabaseError(message)) is True


@pytest.mark.parametrize(
    "code",
    [
        pytest.param(11, id="SQLITE_CORRUPT"),
        pytest.param(779, id="SQLITE_CORRUPT_INDEX"),
        pytest.param(26, id="SQLITE_NOTADB"),
    ],
)
def test_coded_corruption_recovers_only_after_real_stable_probes(tmp_path: Path, code: int) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    corrupted = _corrupt_store(store.path)
    error = sqlite3.DatabaseError("generated opaque diagnostic")
    error.sqlite_errorcode = code
    assert store._recover_fatal_sqlite_store(error)
    quarantined = quarantined_databases(store.guard_home)
    assert len(quarantined) == 1 and quarantined[0].read_bytes() == corrupted
    forensics = json.loads(Path(f"{quarantined[0]}.forensics.json").read_text(encoding="utf-8"))
    assert forensics["sqlite_errorcode"] == code, "forensics must retain the full extended code"
    assert forensics["probe"]["first_state"] == forensics["probe"]["second_state"] == "fatal"
    assert forensics["probe"]["identity_stable"] is True
    with sqlite3.connect(store.path) as connection:
        assert connection.execute("pragma quick_check").fetchone() == ("ok",)


@pytest.mark.parametrize(
    "code",
    [
        pytest.param(5, id="SQLITE_BUSY"),
        pytest.param(262, id="SQLITE_LOCKED_SHAREDCACHE"),
        pytest.param(13, id="SQLITE_FULL"),
        pytest.param(8, id="SQLITE_READONLY"),
    ],
)
def test_nonfatal_numeric_code_prevents_message_from_entering_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    code: int,
) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    original_identity = store.path.stat().st_ino
    error = sqlite3.OperationalError("database disk image is malformed")
    error.sqlite_errorcode = code

    def forbidden_probe(_error: BaseException) -> bool:
        raise AssertionError("nonfatal coded error entered corruption recovery")

    monkeypatch.setattr(store, "_store_is_proven_unusable", forbidden_probe)
    assert not store._recover_fatal_sqlite_store(error)
    assert store.path.stat().st_ino == original_identity
    assert not quarantined_databases(store.guard_home)


@pytest.mark.parametrize(
    "code, message, expected",
    [
        (517, "generated opaque diagnostic", True),  # SQLITE_BUSY_SNAPSHOT
        (262, "generated opaque diagnostic", True),  # SQLITE_LOCKED_SHAREDCACHE
        (3850, "database is locked", False),  # SQLITE_IOERR_LOCK
        (13, "database is busy", False),  # SQLITE_FULL
    ],
)
def test_busy_lock_routing_uses_extended_code_before_message(code: int, message: str, expected: bool) -> None:
    from codex_plugin_scanner.guard.sqlite_profile import sqlite_error_is_busy_locked

    error = sqlite3.OperationalError(message)
    error.sqlite_errorcode = code
    assert sqlite_error_is_busy_locked(error) is expected


def test_transient_io_error_does_not_quarantine_healthy_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    real_connect = store_connection_schema.sqlite3.connect
    attempts = 0

    def fail_once(database: str | Path, timeout: float = 5.0, **kwargs: object) -> sqlite3.Connection:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise sqlite3.OperationalError("disk I/O error")
        return real_connect(database, timeout=timeout, **kwargs)

    monkeypatch.setattr(store_connection_schema.sqlite3, "connect", fail_once)

    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        read_runtime_row(store)

    assert quarantined_databases(store.guard_home) == []
    assert read_runtime_row(store) is None


@pytest.mark.parametrize(
    "answer",
    [
        {"first_state": "io", "identity_stable": True},
        {"first_state": "fatal", "second_state": "io", "guard_home_accepts_write": True, "identity_stable": True},
    ],
)
@pytest.mark.usefixtures("legacy_recovery_runtime")
def test_io_probe_answers_never_quarantine_the_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    answer: dict[str, object],
) -> None:
    # sqlite_store_probe.rs runs the probes; these answers stand for an I/O
    # failure that clears or persists across them.
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    requests: list[dict[str, object]] = []

    def probe_answer(request: dict[str, object]) -> dict[str, object]:
        requests.append(request)
        return {"proven_unusable": False, **answer}

    monkeypatch.setattr("codex_plugin_scanner.guard.sqlite_recovery._probe_answer", probe_answer)

    assert (
        store._recover_fatal_sqlite_store(  # pyright: ignore[reportPrivateUsage]
            sqlite3.DatabaseError("database disk image is malformed")
        )
        is False
    )
    assert [request["op"] for request in requests] == ["detail"]
    assert quarantined_databases(store.guard_home) == []
    assert store.path.is_file()


@pytest.mark.usefixtures("legacy_recovery_runtime")
def test_recovery_restores_readable_quarantined_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    identity = UnlistedCliIdentity(
        cli_id="local-cli.ship-12345678",
        name="ship",
        kind="executable",
        identity_hash="a" * 64,
        example_label="ship",
    )
    store.record_local_cli_observation(identity, seen_at=utc_now())
    store.upsert_local_cli_grant(
        identity=identity,
        state="allowed",
        expected_revision=0,
        updated_at=utc_now(),
    )
    monkeypatch.setattr(store, "_store_is_proven_unusable", lambda _error: True)

    recovered = store._recover_fatal_sqlite_store(  # pyright: ignore[reportPrivateUsage]
        sqlite3.DatabaseError("database disk image is malformed")
    )

    assert recovered is True
    assert getattr(store, "_last_sqlite_recovery", None) == "restored"
    assert _main_quarantined_databases(store.guard_home) == []
    granted = store.read_local_cli_grant(identity.cli_id)
    assert granted is not None
    assert granted["state"] == "allowed"


@pytest.mark.usefixtures("legacy_recovery_runtime")
def test_connect_retries_after_restored_readable_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    identity = UnlistedCliIdentity(
        cli_id="local-cli.ship-12345678",
        name="ship",
        kind="executable",
        identity_hash="a" * 64,
        example_label="ship",
    )
    store.record_local_cli_observation(identity, seen_at=utc_now())
    store.upsert_local_cli_grant(
        identity=identity,
        state="allowed",
        expected_revision=0,
        updated_at=utc_now(),
    )
    original_connect_once = store._connect_once  # pyright: ignore[reportPrivateUsage]
    calls = {"count": 0}

    @contextmanager
    def fail_first_open() -> Iterator[sqlite3.Connection]:
        calls["count"] += 1
        if calls["count"] == 1:
            raise sqlite3.DatabaseError("database disk image is malformed")
        with original_connect_once() as connection:
            yield connection

    monkeypatch.setattr(store, "_connect_once", fail_first_open)
    monkeypatch.setattr(store, "_store_is_proven_unusable", lambda _error: True)

    assert read_runtime_row(store) is None
    granted = store.read_local_cli_grant(identity.cli_id)
    assert granted is not None
    assert granted["state"] == "allowed"
    assert calls["count"] >= 2
    assert _main_quarantined_databases(store.guard_home) == []


def test_connect_retries_busy_lock_without_quarantine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    original_connect_once = store._connect_once  # pyright: ignore[reportPrivateUsage]
    calls = {"count": 0}

    @contextmanager
    def fail_first_busy() -> Iterator[sqlite3.Connection]:
        calls["count"] += 1
        if calls["count"] == 1:
            raise sqlite3.OperationalError("database is locked")
        with original_connect_once() as connection:
            yield connection

    monkeypatch.setattr(store, "_connect_once", fail_first_busy)

    assert read_runtime_row(store) is None
    assert quarantined_databases(store.guard_home) == []
    assert calls["count"] >= 2


def test_stale_fatal_error_does_not_quarantine_healthy_store(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)

    recovered = store._recover_fatal_sqlite_store(  # pyright: ignore[reportPrivateUsage]
        sqlite3.DatabaseError("database disk image is malformed")
    )

    assert recovered is False
    assert quarantined_databases(store.guard_home) == []
    with sqlite3.connect(store.path) as connection:
        assert connection.execute("pragma quick_check").fetchone() == ("ok",)


def test_connect_does_not_quarantine_replacement_inode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home, prime_policy_integrity=False)
    corrupt_bytes = _corrupt_store(store.path)
    failed_stat = store.path.stat()
    failed_identity = failed_stat.st_dev, failed_stat.st_ino
    original_path = guard_home / "failed.db"
    observed_identity: tuple[int, int] | None = None
    original_recover = store._recover_fatal_sqlite_store  # pyright: ignore[reportPrivateUsage]

    def replace_before_recovery(
        error: BaseException,
        *,
        failed_identity: tuple[int, int] | None = None,
    ) -> bool:
        nonlocal observed_identity
        observed_identity = failed_identity
        store.path.replace(original_path)
        with sqlite3.connect(store.path) as connection:
            connection.execute("create table replacement (value integer)")
        return original_recover(error, failed_identity=failed_identity)

    monkeypatch.setattr(store, "_recover_fatal_sqlite_store", replace_before_recovery)

    with pytest.raises(sqlite3.DatabaseError):
        read_runtime_row(store)

    assert observed_identity == failed_identity
    assert original_path.read_bytes() == corrupt_bytes
    assert quarantined_databases(store.guard_home) == []
    with sqlite3.connect(store.path) as connection:
        assert connection.execute("pragma quick_check").fetchone() == ("ok",)


def test_recovery_waits_for_in_flight_connection(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)
    entered = threading.Event()
    release = threading.Event()
    holder_errors: list[sqlite3.DatabaseError] = []

    def hold_connection() -> None:
        try:
            with store._connect():  # pyright: ignore[reportPrivateUsage]
                entered.set()
                assert release.wait(timeout=2)
        except sqlite3.DatabaseError as error:
            holder_errors.append(error)

    holder = threading.Thread(target=hold_connection)
    holder.start()
    assert entered.wait(timeout=1)
    corrupt_bytes = _corrupt_store(store.path)
    recovered: list[bool] = []
    recovery = threading.Thread(
        target=lambda: recovered.append(
            store._recover_fatal_sqlite_store(  # pyright: ignore[reportPrivateUsage]
                sqlite3.DatabaseError("database disk image is malformed")
            )
        )
    )
    recovery.start()
    time.sleep(0.05)
    assert recovery.is_alive()

    release.set()
    holder.join(timeout=2)
    recovery.join(timeout=2)

    assert not holder.is_alive() and not recovery.is_alive()
    assert all(store._is_fatal_sqlite_error(error) for error in holder_errors)
    assert recovered == [True]
    assert quarantined_databases(store.guard_home)[0].read_bytes() == corrupt_bytes


def test_unrelated_sql_error_does_not_enter_recovery(tmp_path: Path) -> None:
    store = GuardStore(tmp_path / "guard", prime_policy_integrity=False)

    with (
        pytest.raises(sqlite3.OperationalError, match="no such table"),
        store._connect() as connection,  # pyright: ignore[reportPrivateUsage]
    ):
        connection.execute("select * from intentionally_missing_table")

    assert quarantined_databases(store.guard_home) == []
