"""Fresh schema ownership selection must never retry a dispatched mutation."""

from __future__ import annotations

import errno
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import sqlite_fresh_initializer as initializer


@pytest.fixture(autouse=True)
def _verified_bundle(monkeypatch):
    status = SimpleNamespace(
        mode="auto",
        available=True,
        compatible=True,
        identity=SimpleNamespace(sha256="verified-fixture"),
        capabilities=SimpleNamespace(features=(initializer._FEATURE,)),
    )
    monkeypatch.setattr(initializer, "native_bundled_helper_status", lambda **kwargs: status)
    monkeypatch.setattr(initializer, "native_runtime_status", lambda **kwargs: status)
    monkeypatch.setattr(initializer, "native_runtime_hostless", lambda: False)


def test_fresh_initializer_skips_windows_before_transport(tmp_path, monkeypatch):
    monkeypatch.setattr(initializer, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(initializer, "runtime_answer", lambda *args, **kwargs: pytest.fail("dispatched"))
    assert initializer.initialize_fresh_schema(tmp_path, deadline=1.0) is False


def test_fresh_initializer_leaves_existing_store_untouched(tmp_path, monkeypatch):
    monkeypatch.setattr(initializer, "os", SimpleNamespace(name="posix", path=initializer.os.path))
    store = tmp_path / "guard.db"
    store.write_bytes(b"existing")
    monkeypatch.setattr(initializer, "runtime_answer", lambda *args, **kwargs: pytest.fail("dispatched"))
    assert initializer.initialize_fresh_schema(tmp_path, deadline=1.0) is False
    assert store.read_bytes() == b"existing"


@pytest.mark.parametrize("platform", ["posix", "nt"])
@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_missing_default_store_with_a_sidecar_never_falls_back(tmp_path, monkeypatch, platform, suffix):
    sidecar = tmp_path / f"guard.db{suffix}"
    sidecar.write_bytes(b"synthetic orphan")
    monkeypatch.setattr(initializer, "os", SimpleNamespace(name=platform))
    monkeypatch.setattr(initializer, "native_bundled_helper_status", lambda **kwargs: pytest.fail("native lookup"))
    monkeypatch.setattr(initializer, "runtime_answer", lambda *args, **kwargs: pytest.fail("dispatched"))
    with pytest.raises(RuntimeError, match="orphaned SQLite sidecar"):
        initializer.initialize_fresh_schema(tmp_path, deadline=1.0)
    assert not (tmp_path / "guard.db").exists()
    assert sidecar.read_bytes() == b"synthetic orphan"


def test_verified_hostless_runtime_keeps_compat_initializer_available(tmp_path, monkeypatch):
    monkeypatch.setattr(initializer, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(
        initializer,
        "native_runtime_status",
        lambda **kwargs: SimpleNamespace(available=False, compatible=False, identity=None),
    )
    monkeypatch.setattr(initializer, "native_runtime_hostless", lambda: True)
    monkeypatch.setattr(initializer, "runtime_answer", lambda *args, **kwargs: pytest.fail("dispatched"))
    assert initializer.initialize_fresh_schema(tmp_path, deadline=1.0) is False
    assert not (tmp_path / "guard.db").exists()


def test_sidecar_appearing_before_dispatch_refuses_legacy_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(initializer, "os", SimpleNamespace(name="posix"))
    sidecar = tmp_path / "guard.db-wal"

    def answer(*args, **kwargs):
        sidecar.write_bytes(b"synthetic late orphan")
        return None

    monkeypatch.setattr(initializer, "runtime_answer", answer)
    with pytest.raises(RuntimeError, match="orphaned SQLite sidecar"):
        initializer.initialize_fresh_schema(tmp_path, deadline=1.0)
    assert not (tmp_path / "guard.db").exists()
    assert sidecar.read_bytes() == b"synthetic late orphan"


def test_inaccessible_sidecar_metadata_is_not_missing(tmp_path, monkeypatch):
    original = Path.lstat

    def lstat(path):
        if path.name == "guard.db-wal":
            raise PermissionError("synthetic inaccessible entry")
        return original(path)

    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(initializer, "runtime_answer", lambda *args, **kwargs: pytest.fail("dispatched"))
    with pytest.raises(RuntimeError, match="could not verify"):
        initializer.initialize_fresh_schema(tmp_path, deadline=1.0)


def test_dangling_sidecar_is_not_missing(tmp_path, monkeypatch):
    import os

    if os.name != "posix":
        pytest.skip("requires unprivileged POSIX symlink creation")
    sidecar = tmp_path / "guard.db-wal"
    sidecar.symlink_to(tmp_path / "absent")
    monkeypatch.setattr(initializer, "runtime_answer", lambda *args, **kwargs: pytest.fail("dispatched"))
    with pytest.raises(RuntimeError, match="orphaned SQLite sidecar"):
        initializer.initialize_fresh_schema(tmp_path, deadline=1.0)
    assert sidecar.is_symlink()
    assert not (tmp_path / "guard.db").exists()


def test_existing_database_sidecars_are_not_mistaken_for_an_orphan(tmp_path, monkeypatch):
    store = tmp_path / "guard.db"
    store.write_bytes(b"synthetic existing")
    sidecar = tmp_path / "guard.db-wal"
    sidecar.write_bytes(b"synthetic existing generation")
    monkeypatch.setattr(initializer, "runtime_answer", lambda *args, **kwargs: pytest.fail("dispatched"))
    assert initializer.initialize_fresh_schema(tmp_path, deadline=1.0) is False
    assert store.read_bytes() == b"synthetic existing"
    assert sidecar.read_bytes() == b"synthetic existing generation"


def test_real_legacy_store_creation_does_not_open_an_orphaned_wal(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing

    from codex_plugin_scanner.guard.store import GuardStore

    source_dir = tmp_path / "old"
    source_dir.mkdir()
    old_db = source_dir / "guard.db"
    home = tmp_path / "fresh"
    home.mkdir()
    with closing(sqlite3.connect(old_db)) as source:
        assert source.execute("pragma journal_mode=wal").fetchone() == ("wal",)
        source.execute("pragma wal_autocheckpoint=0")
        source.execute("create table old_store_sentinel(value text)")
        source.execute("insert into old_store_sentinel values ('synthetic')")
        source.commit()
        wal = (source_dir / "guard.db-wal").read_bytes()
        assert len(wal) > 32
        orphan = home / "guard.db-wal"
        orphan.write_bytes(wal)
        monkeypatch.setattr(
            initializer,
            "native_bundled_helper_status",
            lambda **kwargs: SimpleNamespace(available=False, compatible=False, identity=None),
        )
        monkeypatch.setattr(initializer, "runtime_answer", lambda *args, **kwargs: pytest.fail("dispatched"))
        with pytest.raises(RuntimeError, match="orphaned SQLite sidecar"):
            GuardStore(home, prime_policy_integrity=False)
        assert not (home / "guard.db").exists()
        assert orphan.read_bytes() == wal
        assert source.execute("select value from old_store_sentinel").fetchone() == ("synthetic",)


@pytest.mark.parametrize("dispatched", [False, True])
def test_current_fresh_initializer_refuses_missing_dispatch_or_receipt(tmp_path, monkeypatch, dispatched):
    monkeypatch.setattr(initializer, "os", SimpleNamespace(name="posix", path=initializer.os.path))

    def answer(*args, on_dispatch, **kwargs):
        if dispatched:
            on_dispatch()
        return None

    monkeypatch.setattr(initializer, "runtime_answer", answer)
    if dispatched:
        with pytest.raises(RuntimeError, match="could not confirm"):
            initializer.initialize_fresh_schema(tmp_path, deadline=1.0)
    else:
        with pytest.raises(RuntimeError, match="could not dispatch"):
            initializer.initialize_fresh_schema(tmp_path, deadline=1.0)


def test_fresh_initializer_accepts_only_exact_installed_receipt(tmp_path, monkeypatch):
    monkeypatch.setattr(initializer, "os", SimpleNamespace(name="posix", path=initializer.os.path))

    def answer(feature, command, request, *, on_dispatch, **kwargs):
        assert kwargs["required_runtime_sha256"] == "verified-fixture"
        assert not kwargs.get("allow_bundled_helper")
        request = request()
        assert request is not None
        on_dispatch()
        (Path(request["home"]) / "guard.db").touch()
        return {
            "schema": "guard-sqlite-store-fresh-init-result.v1",
            "request_id": request["request_id"],
            "schema_sha256": request["schema_sha256"],
            "status": "installed",
        }

    monkeypatch.setattr(initializer, "_hardlink_supported", lambda directory: True)
    monkeypatch.setattr(initializer, "runtime_answer", answer)
    assert initializer.initialize_fresh_schema(tmp_path, deadline=1.0) is True


def test_fresh_manifest_matches_live_python_schema_and_canonical_seeds(tmp_path, monkeypatch):
    import hashlib
    import sqlite3
    from contextlib import closing

    from codex_plugin_scanner.guard.store import GuardStore
    from scripts.generate_sqlite_recovery_schema import (
        export_recovery_schema,
        read_recovery_schema_files,
        recovery_schema_files,
    )

    monkeypatch.setattr(GuardStore, "_initialize_fresh_schema_natively", lambda self, deadline: False)
    store = GuardStore(tmp_path / "legacy", prime_policy_integrity=False)
    packaged = read_recovery_schema_files()
    ddl = "".join(text for key, text in sorted(packaged.items()) if key.endswith(".sql"))
    assert hashlib.sha256(ddl.encode()).hexdigest() == initializer._SCHEMA_SHA256

    with closing(sqlite3.connect(store.path)) as python_store, closing(sqlite3.connect(":memory:")) as staged:
        assert python_store.execute("pragma journal_mode").fetchone() == ("wal",)
        assert recovery_schema_files(export_recovery_schema(python_store)) == packaged
        staged.executescript(ddl)
        assert staged.execute("pragma foreign_key_check").fetchall() == []
        assert recovery_schema_files(export_recovery_schema(staged)) == packaged
        # The recovery manifest erases whitespace-only lines. Preserve that
        # manifest, and require precisely the historical blank-line spelling
        # difference in its raw DDL; the installed fresh-owner proof checks
        # exact, unnormalized sqlite_schema.sql against the Python reference.
        schema_rows = "select type, name, tbl_name, sql from sqlite_schema where name not like 'sqlite_%' order by name"
        legacy_rows = python_store.execute(schema_rows).fetchall()
        recovery_rows = staged.execute(schema_rows).fetchall()
        assert len(legacy_rows) == len(recovery_rows)
        for legacy, recovery in zip(legacy_rows, recovery_rows, strict=True):
            if legacy[1] == "native_hook_decision_receipts":
                assert "\n      \n      recorded_at text not null" in legacy[3]
                assert (
                    *legacy[:3],
                    legacy[3].replace("\n      \n      recorded_at", "\n\n      recorded_at", 1),
                ) == recovery
            else:
                assert legacy == recovery


@pytest.mark.parametrize("native_ready", [False, True])
def test_real_initialization_caller_uses_native_under_schema_and_storage_locks(tmp_path, monkeypatch, native_ready):
    from contextlib import contextmanager

    from codex_plugin_scanner.guard import store_connection_schema as schema

    events = []
    original_lock = schema.StoreConnectionSchemaMixin._hold_advisory_file_lock
    original_storage = schema.StoreConnectionSchemaMixin._hold_storage_gate

    class Store(schema.StoreConnectionSchemaMixin):
        guard_home = tmp_path
        path = tmp_path / "guard.db"

        @contextmanager
        def _hold_advisory_file_lock(self, **kwargs):
            assert kwargs["path"] == tmp_path / "schema-migration.lock"
            with original_lock(self, **kwargs):
                events.append("schema-acquired")
                yield
                events.append("schema-release")

        @contextmanager
        def _hold_storage_gate(self, *, exclusive):
            assert exclusive and events[-1] == "schema-acquired"
            with original_storage(self, exclusive=exclusive):
                events.append("storage-acquired")
                yield
            events.append("storage-release")

        def _initialize_schema(self):
            assert events[-1] == "storage-release"
            events.append("python")

        def _initialize_policy_integrity(self):
            assert events[-1] == "schema-release"
            events.append("integrity")

    def owner(home, *, deadline):
        assert home == tmp_path and events[-1] == "storage-acquired"
        events.append("native")
        return native_ready

    monkeypatch.setattr(initializer, "initialize_fresh_schema", owner)
    monkeypatch.setattr(schema, "os", SimpleNamespace(name="posix", path=schema.os.path))
    Store()._initialize_serialized_once()
    assert events == [
        "schema-acquired",
        "storage-acquired",
        "native",
        "storage-release",
        *([] if native_ready else ["python"]),
        "schema-release",
        "integrity",
    ]


def test_runtime_does_not_dispatch_to_an_unverified_selected_binary(monkeypatch, tmp_path):
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer

    selected = SimpleNamespace(
        mode="auto",
        available=True,
        compatible=True,
        identity=SimpleNamespace(sha256="other", path=tmp_path / "other"),
        capabilities=SimpleNamespace(features=("native-sqlite-store-fresh-init-v1",)),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **kwargs: selected)
    monkeypatch.setattr(native_runtime, "_run_native_process", lambda *args, **kwargs: pytest.fail("unverified launch"))
    assert (
        runtime_answer(
            "native-sqlite-store-fresh-init-v1",
            "sqlite-store-fresh-init",
            {},
            output_limit=4096,
            timeout_seconds=1.0,
            required_runtime_sha256="verified-fixture",
            on_dispatch=lambda: pytest.fail("unverified dispatch"),
        )
        is None
    )


def _selected_fresh_runtime(monkeypatch, tmp_path, *, digest="verified-fixture", features=None, transport_run=None):
    from codex_plugin_scanner.guard import native_runtime

    selected = SimpleNamespace(
        mode="auto",
        available=True,
        compatible=True,
        identity=SimpleNamespace(sha256=digest, path=tmp_path / "runtime"),
        capabilities=SimpleNamespace(features=("native-sqlite-store-fresh-init-v1",) if features is None else features),
    )
    monkeypatch.setattr(initializer, "native_runtime_status", lambda **kwargs: selected)
    answer = initializer.runtime_answer

    def controlled_answer(*args, **kwargs):
        # Exercise the real preflight/request-builder/dispatch boundary, but
        # do not change the status of any unrelated GuardStore operation.
        with monkeypatch.context() as transport:
            transport.setattr(native_runtime, "native_runtime_status", lambda **kwargs: selected)
            run = transport_run or (lambda *args, **kwargs: pytest.fail("dispatched"))
            transport.setattr(native_runtime, "_run_native_process", run)
            return answer(*args, **kwargs)

    monkeypatch.setattr(initializer, "runtime_answer", controlled_answer)


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
def test_real_link_probe_removes_both_private_entries(tmp_path):
    assert initializer._hardlink_supported(tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
def test_supported_link_dispatches_once_after_private_probe(tmp_path, monkeypatch):
    import json

    requests = []

    def installed(executable, arguments, **kwargs):
        assert arguments == ("sqlite-store-fresh-init", "--stdin")
        request = json.loads(kwargs["input_text"])
        requests.append(request)
        stage = Path(request["stage"])
        assert stage.parent.parent == tmp_path.resolve()
        assert list(stage.parent.iterdir()) == []
        (tmp_path / "guard.db").touch()
        return json.dumps(
            {
                "schema": "guard-sqlite-store-fresh-init-result.v1",
                "request_id": request["request_id"],
                "schema_sha256": request["schema_sha256"],
                "status": "installed",
            }
        )

    _selected_fresh_runtime(monkeypatch, tmp_path, transport_run=installed)
    assert initializer.initialize_fresh_schema(tmp_path, deadline=time.monotonic() + 5) is True
    assert len(requests) == 1
    assert not list(tmp_path.glob("sqlite-recovery-*"))


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
@pytest.mark.parametrize(
    "error_number", sorted({errno.ENOTSUP, errno.EOPNOTSUPP, errno.EPERM}) if os.name == "posix" else [0]
)
def test_unsupported_link_uses_real_legacy_schema_before_dispatch(tmp_path, monkeypatch, error_number):
    from codex_plugin_scanner.guard.store import GuardStore

    _selected_fresh_runtime(monkeypatch, tmp_path)
    probes = []

    def unsupported(source, target):
        # Both entries are in the same private staging subdirectory.
        assert source.parent == target.parent
        assert source.parent.parent.parent == tmp_path.resolve()
        assert source.is_file() and not target.exists()
        assert not (tmp_path / "guard.db").exists()
        probes.append(source.parent)
        raise OSError(error_number, "synthetic unsupported hardlink")

    monkeypatch.setattr(initializer, "_link", unsupported)
    monkeypatch.setattr(initializer, "_linux_fat_mount", lambda _path: error_number == errno.EPERM)
    store = GuardStore(tmp_path, prime_policy_integrity=False)
    assert len(probes) == 1
    assert store._schema_is_current()
    assert not probes[0].exists()
    assert not list(tmp_path.glob("sqlite-recovery-*"))


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
@pytest.mark.parametrize("late_entry", ["guard.db", "guard.db-wal", "guard.db-shm", "guard.db-journal"])
def test_unsupported_link_does_not_fallback_if_destination_changes(tmp_path, monkeypatch, late_entry):
    _selected_fresh_runtime(monkeypatch, tmp_path)

    def unsupported(source, target):
        (tmp_path / late_entry).write_bytes(b"synthetic concurrent entry")
        raise OSError(errno.EOPNOTSUPP, "synthetic unsupported hardlink")

    monkeypatch.setattr(initializer, "_link", unsupported)
    with pytest.raises(RuntimeError, match=r"destination changed|orphaned SQLite sidecar"):
        initializer.initialize_fresh_schema(tmp_path, deadline=time.monotonic() + 5)
    assert (tmp_path / late_entry).read_bytes() == b"synthetic concurrent entry"
    assert not list(tmp_path.glob("sqlite-recovery-*"))


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
@pytest.mark.parametrize("error_number", [errno.EIO, errno.EPERM, errno.EACCES])
def test_ambiguous_link_probe_failure_does_not_fallback(tmp_path, monkeypatch, error_number):
    _selected_fresh_runtime(monkeypatch, tmp_path)

    def rejected(source, target):
        raise OSError(error_number, "synthetic ambiguous hardlink failure")

    monkeypatch.setattr(initializer, "_link", rejected)
    monkeypatch.setattr(initializer, "_linux_fat_mount", lambda _path: False)
    with pytest.raises(RuntimeError, match="publication support"):
        initializer.initialize_fresh_schema(tmp_path, deadline=time.monotonic() + 5)
    assert not (tmp_path / "guard.db").exists()
    assert not list(tmp_path.glob("sqlite-recovery-*"))


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
@pytest.mark.parametrize(
    ("digest", "features"),
    [("verified-fixture", ()), ("different-runtime", ("native-sqlite-store-fresh-init-v1",))],
)
def test_nonselected_or_old_runtime_never_probes_link_support(tmp_path, monkeypatch, digest, features):
    _selected_fresh_runtime(monkeypatch, tmp_path, digest=digest, features=features)
    monkeypatch.setattr(initializer, "_hardlink_supported", lambda directory: pytest.fail("old runtime probe"))
    assert initializer.initialize_fresh_schema(tmp_path, deadline=time.monotonic() + 5) is False
    assert not (tmp_path / "guard.db").exists()


@pytest.mark.parametrize("status", ["refused", "exists", "publication_unconfirmed"])
def test_noninstalled_postdispatch_receipt_never_permits_fallback(tmp_path, monkeypatch, status):
    monkeypatch.setattr(initializer, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(initializer, "_hardlink_supported", lambda directory: True)

    def answer(feature, command, request, *, on_dispatch, **kwargs):
        request = request()
        assert request is not None
        on_dispatch()
        (Path(request["home"]) / "guard.db").write_bytes(b"synthetic native destination")
        return {
            "schema": "guard-sqlite-store-fresh-init-result.v1",
            "request_id": request["request_id"],
            "schema_sha256": request["schema_sha256"],
            "status": status,
        }

    monkeypatch.setattr(initializer, "runtime_answer", answer)
    with pytest.raises(RuntimeError, match="could not confirm"):
        initializer.initialize_fresh_schema(tmp_path, deadline=1.0)
    assert (tmp_path / "guard.db").read_bytes() == b"synthetic native destination"
    assert not list(tmp_path.glob("sqlite-recovery-*"))
