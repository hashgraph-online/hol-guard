"""Installed wheel proof of fresh schema ownership and existing-store compatibility."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

_PROBE = """
import hashlib
import os
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.store_workspace_assessment_schema import (
    workspace_fix_verification_schema_is_current,
)

root = Path(sys.argv[1])
expected_native = os.name == "posix" and sys.argv[2] == "current"
bundled_digest, selected_digest = sys.argv[3:5]
selected = native_runtime.native_runtime_status()
assert selected.identity and selected.identity.sha256 == selected_digest
if os.name == "posix":
    import time
    bundled = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert bundled.identity and bundled.identity.sha256 == bundled_digest
assert (selected_digest == bundled_digest) == (sys.argv[2] == "current")

legacy = GuardStore._initialize_schema
legacy_calls = []
native_calls = []
run_native = native_runtime._run_native_process

def observed_native(executable, args, **kwargs):
    if args == ("sqlite-store-fresh-init", "--stdin"):
        with Path(executable).open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        assert digest == bundled_digest == selected_digest
        native_calls.append(executable)
    return run_native(executable, args, **kwargs)

native_runtime._run_native_process = observed_native

def observed_legacy(self, **kwargs):
    legacy_calls.append(self.path)
    return legacy(self, **kwargs)

GuardStore._initialize_schema = observed_legacy

def migration_timestamp(version, timestamp, *, native_owner):
    parsed = datetime.fromisoformat(timestamp)
    if parsed.tzinfo is None:
        # The historical receipt schema inserts versions 26 and 29 using
        # SQLite datetime('now'), which emits a UTC clock without an offset.
        assert not native_owner and version in (26, 29)
        assert timestamp == parsed.strftime("%Y-%m-%d %H:%M:%S")
        parsed = parsed.replace(tzinfo=timezone.utc)
    assert abs((datetime.now(timezone.utc) - parsed).total_seconds()) < 300

def schema_facts(db, *, native_owner):
    assert db.execute("pragma integrity_check").fetchone() == ("ok",)
    assert db.execute("pragma auto_vacuum").fetchone() == (2,)
    assert db.execute("pragma journal_mode").fetchone() == ("wal",)
    versions = db.execute("select version, applied_at from schema_migrations order by version").fetchall()
    for version, timestamp in versions:
        migration_timestamp(version, timestamp, native_owner=native_owner)
    # Absent and zero sequence rows both assign 1 to the first insert.
    # Neither path may advance a counter for a row that does not exist.
    sequences = db.execute("select name, seq from sqlite_sequence order by name").fetchall()
    assert all(seq == 0 for _, seq in sequences)
    device = db.execute("select device_key, installation_id from guard_devices").fetchall()
    assert len(device) == 1 and device[0][0] == "local-device"
    assert UUID(device[0][1]).version == 4
    return [version for version, _ in versions]

fresh = GuardStore(root / "fresh", prime_policy_integrity=False)
assert legacy_calls == ([] if expected_native else [fresh.path])
assert len(native_calls) == int(expected_native)
assert fresh._schema_is_current()
with closing(sqlite3.connect(fresh.path)) as db:
    assert db.execute("pragma journal_mode").fetchone() == ("wal",)
    assert db.execute("pragma foreign_key_check").fetchall() == []
    assert workspace_fix_verification_schema_is_current(db)
    objects = db.execute(
        "select type, name, tbl_name, sql from sqlite_schema where name not like 'sqlite_%' order by name"
    ).fetchall()
    versions = schema_facts(db, native_owner=expected_native)
    marker = db.execute("select version, checksum from local_cli_schema_migration").fetchall()

actual_fresh = GuardStore._initialize_fresh_schema_natively
GuardStore._initialize_fresh_schema_natively = lambda self, deadline: False
reference = GuardStore(root / "reference", prime_policy_integrity=False)
with closing(sqlite3.connect(reference.path)) as db:
    assert workspace_fix_verification_schema_is_current(db)
    assert objects == db.execute(
        "select type, name, tbl_name, sql from sqlite_schema where name not like 'sqlite_%' order by name"
    ).fetchall()
    assert versions == schema_facts(db, native_owner=False)
    assert marker == db.execute("select version, checksum from local_cli_schema_migration").fetchall()
    db.execute("create table initialization_proof_sentinel (value integer)")
    db.execute("insert into initialization_proof_sentinel values (12)")
    db.commit()

GuardStore._initialize_fresh_schema_natively = actual_fresh
GuardStore(root / "reference", prime_policy_integrity=False)
with closing(sqlite3.connect(reference.path)) as db:
    assert db.execute("select value from initialization_proof_sentinel").fetchone() == (12,)
"""


def assert_installed_fresh_sqlite(root: Path, *, bundled_digest: str, selected_digest: str) -> None:
    """Exercise startup in a fresh process without changing the suite's selected runtime."""
    root.mkdir()
    environment = os.environ.copy()
    isolated_home = root / "home"
    isolated_home.mkdir()
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME"):
        environment[name] = str(isolated_home)
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _PROBE,
            str(root),
            "current" if bundled_digest == selected_digest else "previous",
            bundled_digest,
            selected_digest,
        ],
        cwd=root,
        env=environment,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert result.returncode == 0, result.stderr
