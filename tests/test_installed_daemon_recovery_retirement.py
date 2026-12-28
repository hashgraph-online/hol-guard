"""Installed candidate/prior native recovery uses the same held file, without launching a daemon."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import NoReturn
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_daemon_manage as manager
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests.daemon_recovery_lock_support import LOCK_TIMEOUT, hold_recovery_lock, native_recovery_without_launch

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _selected_identity(kind: str):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    assert Path(manager.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_RECOVERY_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert (package / "guard/native_daemon_manage.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_daemon_manage.py"
        )
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    for obsolete in ("guard_recovery_posture", "reap_orphaned_daemon_workers", "_guard_daemon_recovery_lock"):
        assert not hasattr(manager, obsolete)

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_RECOVERY_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    with expected.open("rb") as binary:
        assert hashlib.file_digest(binary, "sha256").hexdigest() == identity.sha256
    assert "daemon-manage-v1" in caps.features
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    candidate = (package / "_native" / runtime_name).resolve()
    if kind == "current":
        assert expected == candidate
        assert status.manifest and identity.sha256 == status.manifest.runtime_sha256 == bundled["runtime_sha256"]
        assert caps.build_sha == status.manifest.source_sha == bundled["source_sha"]
    else:
        assert kind == "previous" and expected != candidate
        assert caps.build_sha == _PREVIOUS_SOURCE
        manifest, _ = _manifest_for_bundled_identity(identity, expected_package_version="3.62.0")
        assert manifest and manifest.source_sha == _PREVIOUS_SOURCE and manifest.runtime_sha256 == identity.sha256
        platform = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (manifest.target, manifest.platform_tag, caps.target) == platform[sys.platform]
    return identity.path.resolve(), identity.sha256, caps.build_sha


def test_installed_native_recovery_honors_legacy_lock_without_switching_peer(tmp_path: Path) -> None:
    selected = _selected_identity(os.environ["HOL_GUARD_RECOVERY_RUNTIME_KIND"])
    home = tmp_path / "recovery-guard"
    with hold_recovery_lock(home):
        lock = home / "daemon-recovery.lock"
        original = lock.stat()
        identity = (original.st_dev, original.st_ino)
        started = time.monotonic()
        result = native_recovery_without_launch(home, 250)
        assert result == {"error": LOCK_TIMEOUT, "kind": "runtime", "code": "daemon_unavailable"}
        assert time.monotonic() - started < 5.0
        assert (lock.stat().st_dev, lock.stat().st_ino) == identity
    # Absence of a launch command ensures this advances through the real lock
    # without executing or starting anything else.
    result = native_recovery_without_launch(home, 1500)
    assert isinstance(result.get("error"), str) and result["error"] != LOCK_TIMEOUT and "url" not in result
    assert (lock.stat().st_dev, lock.stat().st_ino) == identity
    assert _selected_identity(os.environ["HOL_GUARD_RECOVERY_RUNTIME_KIND"]) == selected


def test_installed_sqlite_quarantine_fresh_uses_selected_runtime_and_preserves_prior_fallback(
    tmp_path: Path,
) -> None:
    from codex_plugin_scanner.guard import sqlite_recovery, store_storage_gate
    from codex_plugin_scanner.guard.sqlite_quarantine_forensics import sqlite_quarantine_facts
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.guard_sqlite_recovery_support import quarantined_databases

    kind = os.environ["HOL_GUARD_RECOVERY_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert Path(sqlite_recovery.__file__).resolve().is_relative_to(package)
    with ZipFile(Path(os.environ["HOL_GUARD_RECOVERY_INSTALLED_WHEEL"]).resolve()) as archive:
        assert Path(sqlite_recovery.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/sqlite_recovery.py"
        )
    status = native_runtime_status()
    assert status.capabilities
    features = status.capabilities.features
    if kind == "current":
        assert "native-sqlite-store-recovery-schema-v1" in features
        assert "native-sqlite-store-recovery-v1" in features
    else:
        assert kind == "previous"
        assert "native-sqlite-store-recovery-v1" not in features
        assert "native-sqlite-store-recovery-schema-v1" not in features

    home = tmp_path / "sqlite-recovery-guard"
    home.mkdir(mode=0o700)
    path = home / "guard.db"
    original = b"not a SQLite database\x00installed synthetic recovery fixture"
    path.write_bytes(original)
    # Mirror the host's real pre-recovery shared-gate acquisition. The
    # native recovery owner must open the existing lock, never create it.
    gate_path = home / "storage-access.lock"
    with store_storage_gate.hold_storage_gate(home, exclusive=False):
        stat = path.stat()
        gate = gate_path.stat()
        gate_identity = (gate.st_dev, gate.st_ino)
    device, inode = (stat.st_dev, stat.st_ino) if os.name == "posix" else (0, 0)
    stamp = (device, inode, stat.st_size, stat.st_mtime_ns)
    facts = sqlite_quarantine_facts(sqlite3.DatabaseError("file is not a database"), datetime.now(timezone.utc))

    def no_python_stage() -> NoReturn:
        pytest.fail("this selected-runtime request must not stage via Python")

    receipt_path = home / "guard.db.recovery-receipt"
    attempted, refused = sqlite_recovery.recover_sqlite_store_natively(
        home, "installed-invalid-stamp", facts, (device, inode, stat.st_size + 1, stat.st_mtime_ns), no_python_stage
    )
    if kind == "current":
        assert attempted and refused is not None and refused.get("status") == "changed"
    else:
        assert (attempted, refused) == (False, None)
    assert path.read_bytes() == original
    assert not quarantined_databases(home)
    assert not receipt_path.exists()
    assert not (home / "guard.db.quarantine-pending").exists()
    assert not list(home.glob("sqlite-recovery-*"))
    assert (gate_path.stat().st_dev, gate_path.stat().st_ino) == gate_identity

    quarantine_id = "installed-sqlite-recovery"
    attempted, answer = sqlite_recovery.recover_sqlite_store_natively(
        home, quarantine_id, facts, stamp, no_python_stage
    )
    if kind == "current":
        assert attempted and answer is not None
        assert answer.get("status") == "reinitialized"
        assert answer.get("quarantine_id") == quarantine_id
        assert answer.get("salvage") == {"cloud_review": False, "local_cli": False}
        archived = home / f"guard.db.corrupt-{quarantine_id}"
        assert quarantined_databases(home) == [archived]
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        assert set(receipt) == {"quarantine_id", "original", "replacement"}
        assert receipt["quarantine_id"] == quarantine_id
        assert isinstance(receipt["original"], str) and receipt["original"].endswith(
            f":{stat.st_size}:{stat.st_mtime_ns}"
        )
        assert isinstance(receipt["replacement"], str) and receipt["replacement"] != receipt["original"]
        if os.name == "posix":
            assert receipt["original"] == f"{device}:{inode}:{stat.st_size}:{stat.st_mtime_ns}"
        assert archived.read_bytes() == original
    else:
        # The signed prior binary has no native quarantine operation; the
        # installed current host must use its existing local compatibility path.
        assert (attempted, answer) == (False, None)
        assert path.read_bytes() == original and not quarantined_databases(home)
        store = GuardStore(home, prime_policy_integrity=False)
        assert store.path == path
        (archived,) = quarantined_databases(home)
        assert archived.read_bytes() == original
        assert not receipt_path.exists()

    assert not (home / "guard.db.quarantine-pending").exists()
    assert not list(home.glob("sqlite-recovery-*"))
    assert (gate_path.stat().st_dev, gate_path.stat().st_ino) == gate_identity
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("pragma quick_check").fetchone() == ("ok",)
        assert db.execute("pragma auto_vacuum").fetchone() == (2,)
        assert db.execute("pragma foreign_key_check").fetchall() == []
        assert {row[0] for row in db.execute("select version from schema_migrations")} == (
            set(range(2, 24)) | set(range(25, 37))
        )
        for table in (
            "approval_requests",
            "guard_review_outbox_events",
            "local_cli_grant",
            "local_mcp_provider_grant",
            "extension_control_authority_snapshot",
        ):
            assert db.execute(f"select count(*) from {table}").fetchone() == (0,)
        assert db.execute("select generation from guard_review_outbox_wake_state").fetchone() == (0,)
        assert db.execute("select epoch from extension_control_authority_epoch").fetchone() == (0,)
        if kind == "current":
            assert db.execute("select * from sqlite_sequence").fetchall() == []
            assert db.execute("select name from sqlite_schema where name like 'sqlite_stat%'").fetchall() == []
    assert _selected_identity(kind) == selected
