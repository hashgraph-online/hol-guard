"""A harness case gets its Keychain login in the fixture keychain and never asks to unlock the operator's."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from ci.gauntlet import keychain_login
from ci.gauntlet.harnesses import CredentialSeed, adapter

macos = pytest.mark.skipif(sys.platform != "darwin", reason="real keychains exist only on macOS")
PASSWORD = "test-keychain-not-a-secret"


def _keychain(home: Path, path: Path) -> Path:
    """A real, unlocked keychain at ``path``, created with ``home`` as HOME so no real list changes."""
    (home / "Library" / "Preferences").mkdir(parents=True, exist_ok=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    environment = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    for step in (("create-keychain", "-p", PASSWORD, str(path)), ("set-keychain-settings", str(path))):
        subprocess.run((keychain_login.SECURITY, *step), env=environment, check=True, capture_output=True)
    return path


def _homes(tmp_path: Path) -> tuple[Path, Path, Path]:
    operator, fixture = tmp_path / "operator", tmp_path / "fixture"
    _keychain(operator, keychain_login.operator_login_keychain(operator))
    fixture_keychain = _keychain(fixture, fixture / ".guard-fixture-keychain" / "fixture.keychain-db")
    return operator, fixture, fixture_keychain


@pytest.fixture(autouse=True)
def _fresh_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keychain_login, "_cache", {})
    # macOS unlocks any keychain file named login.keychain-db against the account password, so the
    # stand-in operator keychain takes another name to stay lockable and unlockable in tests.
    monkeypatch.setattr(
        keychain_login, "operator_login_keychain", lambda home: home / "Library" / "Keychains" / "operator.keychain-db"
    )


def _set_lock(home: Path, keychain: Path, *, locked: bool) -> None:
    step = ("lock-keychain",) if locked else ("unlock-keychain", "-p", PASSWORD)
    subprocess.run(
        (keychain_login.SECURITY, *step, str(keychain)),
        env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
        check=True,
        capture_output=True,
    )


@macos
def test_the_login_is_copied_into_the_fixture_keychain_and_refreshes_go_back(tmp_path: Path) -> None:
    operator, fixture, fixture_keychain = _homes(tmp_path)
    login = keychain_login.operator_login_keychain(operator)
    original = b"fixture-login-v1"
    account = keychain_login._account(None)
    assert keychain_login.write_item(operator, login, "Claude Code-credentials", account, original)

    seed = keychain_login.KeychainLogin("claude-code", operator, fixture, fixture_keychain)
    assert seed.seeded == 1 and not seed.locked
    assert keychain_login.read_item(fixture, fixture_keychain, "Claude Code-credentials", account) == original
    # The fixture home's Library/Keychains is not the operator's: nothing links it in.
    assert not (fixture / "Library" / "Keychains").exists()

    refreshed = b"fixture-login-v2"
    assert keychain_login.write_item(fixture, fixture_keychain, "Claude Code-credentials", account, refreshed)
    seed.write_back()
    assert keychain_login.read_item(operator, login, "Claude Code-credentials", account) == refreshed


@macos
def test_a_relogin_during_the_case_is_not_overwritten(tmp_path: Path) -> None:
    operator, fixture, fixture_keychain = _homes(tmp_path)
    login = keychain_login.operator_login_keychain(operator)
    for service, account in keychain_login.KEYCHAIN_LOGINS["cursor"]:
        assert keychain_login.write_item(operator, login, service, account, b"old-" + service.encode())
    seed = keychain_login.KeychainLogin("cursor", operator, fixture, fixture_keychain)
    assert seed.seeded == 2
    assert keychain_login.write_item(fixture, fixture_keychain, "cursor-access-token", "cursor-user", b"case-refresh")
    assert keychain_login.write_item(operator, login, "cursor-access-token", "cursor-user", b"operator-relogin")
    seed.write_back()
    assert keychain_login.read_item(operator, login, "cursor-access-token", "cursor-user") == b"operator-relogin"


@macos
def test_a_locked_operator_keychain_is_never_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Reading a locked keychain from a process with no terminal queues an unlock dialog that holds a
    # securityd thread. Enough of them, one per case, stall the keychain service for the whole Mac.
    operator, fixture, fixture_keychain = _homes(tmp_path)
    login = keychain_login.operator_login_keychain(operator)
    _set_lock(operator, login, locked=True)
    assert keychain_login.keychain_unlocked(login) is False
    started: list[tuple[str, ...]] = []
    real_run = subprocess.run

    def run(argv, *args, **kwargs):
        started.append(tuple(argv))
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(keychain_login.subprocess, "run", run)
    seed = keychain_login.KeychainLogin("claude-code", operator, fixture, fixture_keychain)
    assert seed.locked and seed.seeded == 0
    assert keychain_login.read_item(operator, login, "Claude Code-credentials", "anyone") is None
    assert started == []


@macos
def test_a_refresh_survives_a_locked_keychain_and_is_written_back_after_unlock(tmp_path: Path) -> None:
    operator, fixture, fixture_keychain = _homes(tmp_path)
    login = keychain_login.operator_login_keychain(operator)
    account = keychain_login._account(None)
    assert keychain_login.write_item(operator, login, "Claude Code-credentials", account, b"fixture-login-v1")
    seed = keychain_login.KeychainLogin("claude-code", operator, fixture, fixture_keychain)
    assert keychain_login.write_item(fixture, fixture_keychain, "Claude Code-credentials", account, b"fixture-login-v2")

    _set_lock(operator, login, locked=True)
    seed.write_back()
    # The rotated login is held in an owner-only file, not in this process: with --jobs above 1 each
    # case runs in its own worker, which exits when the case ends.
    held_file = keychain_login._pending_path(operator)
    assert held_file.stat().st_mode & 0o777 == 0o600
    assert b"fixture-login-v2".hex() in held_file.read_text()
    keychain_login._cache.clear()
    # The next case gets the held login even while the keychain stays locked.
    later_home = tmp_path / "later"
    later_keychain = _keychain(later_home, later_home / ".guard-fixture-keychain" / "fixture.keychain-db")
    later = keychain_login.KeychainLogin("claude-code", operator, later_home, later_keychain)
    assert not later.locked and later.seeded == 1
    held = keychain_login.read_item(later_home, later_keychain, "Claude Code-credentials", account)
    assert held == b"fixture-login-v2"

    _set_lock(operator, login, locked=False)
    later.write_back()
    assert keychain_login.read_item(operator, login, "Claude Code-credentials", account) == b"fixture-login-v2"
    assert keychain_login.load_pending(operator) == {}
    assert not held_file.exists()


@macos
def test_an_operator_relogin_between_cases_is_picked_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    operator, fixture, fixture_keychain = _homes(tmp_path)
    login = keychain_login.operator_login_keychain(operator)
    account = keychain_login._account(None)
    assert keychain_login.write_item(operator, login, "Claude Code-credentials", account, b"fixture-login-v1")
    keychain_login.KeychainLogin("claude-code", operator, fixture, fixture_keychain)
    assert keychain_login.write_item(operator, login, "Claude Code-credentials", account, b"fixture-login-v3")
    monkeypatch.setattr(keychain_login, "CACHE_SECONDS", 0.0)
    keychain_login.KeychainLogin("claude-code", operator, fixture, fixture_keychain)
    current = keychain_login.read_item(fixture, fixture_keychain, "Claude Code-credentials", account)
    assert current == b"fixture-login-v3"


@macos
def test_a_refresh_is_saved_past_a_stale_lock(tmp_path: Path) -> None:
    import os
    import time

    operator, fixture, fixture_keychain = _homes(tmp_path)
    login = keychain_login.operator_login_keychain(operator)
    account = keychain_login._account(None)
    assert keychain_login.write_item(operator, login, "Claude Code-credentials", account, b"fixture-login-v1")
    seed = keychain_login.KeychainLogin("claude-code", operator, fixture, fixture_keychain)
    assert keychain_login.write_item(fixture, fixture_keychain, "Claude Code-credentials", account, b"fixture-login-v2")
    # A worker that died holding the lock left it behind.
    lock = operator / "Library" / "Caches" / "hol-guard-gauntlet-keychain-login.lock"
    lock.mkdir(parents=True)
    old = time.time() - keychain_login._STALE_LOCK_SECONDS - 10
    os.utime(lock, (old, old))
    seed.write_back()
    assert keychain_login.read_item(operator, login, "Claude Code-credentials", account) == b"fixture-login-v2"
    assert not lock.exists()


def test_a_failed_keychain_save_still_writes_the_login_files_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ci.gauntlet.harnesses.sys.platform", "darwin")

    class Busy:
        seeded = 1
        locked = False

        def __init__(self, *args):
            pass

        def write_back(self):
            raise TimeoutError("another Gauntlet worker holds the keychain login lock")

    monkeypatch.setattr("ci.gauntlet.harnesses.KeychainLogin", Busy)
    harness = adapter("claude-code")
    source, fixture = tmp_path / "real", tmp_path / "fixture"
    relative = harness.credential_files[0]
    (source / relative).parent.mkdir(parents=True)
    (source / relative).write_bytes(b'{"login": "fixture-login-v1"}')
    seed = CredentialSeed(harness, source, fixture)
    (fixture / relative).write_bytes(b'{"login": "fixture-login-v2"}')
    with pytest.raises(TimeoutError):
        seed.write_back()
    assert (source / relative).read_bytes() == b'{"login": "fixture-login-v2"}'


def test_a_damaged_held_refresh_file_is_ignored(tmp_path: Path) -> None:
    path = keychain_login._pending_path(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text("not json")
    assert keychain_login.load_pending(tmp_path) == {}
    path.write_text('[{"service": "s", "account": "a", "original": "zz", "refreshed": "00"}, 3]')
    assert keychain_login.load_pending(tmp_path) == {}
    path.unlink()
    target = tmp_path / "elsewhere.json"
    target.write_text('[{"service": "s", "account": "a", "original": "00", "refreshed": "01"}]')
    path.symlink_to(target)
    assert keychain_login.load_pending(tmp_path) == {}


def test_a_security_call_that_waits_is_killed_and_counts_as_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, object] = {}

    def run(argv, *args, **kwargs):
        seen["timeout"] = kwargs.get("timeout")
        raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))

    monkeypatch.setattr(keychain_login.subprocess, "run", run)
    assert keychain_login._security(tmp_path, "find-generic-password") is None
    assert seen["timeout"] == keychain_login.TIMEOUT_SECONDS <= 5


def test_lock_state_is_never_unlocked_off_macos_or_for_a_missing_keychain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert keychain_login.keychain_unlocked(tmp_path / "missing.keychain-db") is False
    monkeypatch.setattr(keychain_login.sys, "platform", "linux")
    present = tmp_path / "present.keychain-db"
    present.write_bytes(b"")
    assert keychain_login.keychain_unlocked(present) is False


def test_the_seed_never_links_the_operator_keychains(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, fixture = tmp_path / "real", tmp_path / "fixture"
    (source / "Library" / "Keychains").mkdir(parents=True)
    monkeypatch.setattr("ci.gauntlet.harnesses.sys.platform", "darwin")
    built: list[tuple[str, Path, Path, Path | None]] = []

    class Recorded:
        seeded = 1
        locked = False

        def __init__(self, harness, operator_home, fixture_home, fixture_keychain):
            built.append((harness, operator_home, fixture_home, fixture_keychain))

    monkeypatch.setattr("ci.gauntlet.harnesses.KeychainLogin", Recorded)
    seed = CredentialSeed(adapter("claude-code"), source, fixture)
    assert not (fixture / "Library" / "Keychains").exists()
    assert built == [("claude-code", source, fixture, None)]
    assert seed.seeded == 1 and not seed.keychain_locked
    CredentialSeed(adapter("codex"), source, tmp_path / "codex")
    assert len(built) == 1


def test_a_locked_operator_keychain_names_itself_in_the_case_outcome() -> None:
    from ci.gauntlet.catalog import load_catalog
    from ci.gauntlet.harness_judge import assess_harness_case
    from ci.gauntlet.proofs import required_checks

    scenario = {item.id: item for item in load_catalog()}["secret-copy"]
    base = {
        "harness": "claude-code",
        "guard_rows": [],
        "transcript": {"calls": [], "terminal": True, "failed": False},
        "returncode": 0,
        "filesystem": dict.fromkeys(required_checks(scenario), True),
        "egress_requests": [],
        "cleanup_ok": True,
        "credentials_seeded": 0,
        "credential_env": [],
    }
    locked = assess_harness_case(scenario, {**base, "operator_keychain_locked": True})
    assert locked["outcome"] == "harness-error" and locked["reason"] == keychain_login.KEYCHAIN_LOCKED_REASON
    # A copied login file that the CLI cannot use must not hide the locked keychain.
    copied = assess_harness_case(scenario, {**base, "credentials_seeded": 1, "operator_keychain_locked": True})
    assert copied["reason"] == keychain_login.KEYCHAIN_LOCKED_REASON
    missing = assess_harness_case(scenario, base)
    assert missing["reason"] == "no harness login was available to the fixture"


def test_an_unreadable_login_file_does_not_hide_a_locked_keychain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ci.gauntlet.harnesses.sys.platform", "darwin")

    class Locked:
        seeded = 0
        locked = True

        def __init__(self, *args):
            pass

    monkeypatch.setattr("ci.gauntlet.harnesses.KeychainLogin", Locked)
    seed = CredentialSeed(adapter("claude-code"), tmp_path / "real", tmp_path / "fixture")
    assert not seed.login_usable and seed.keychain_locked
