"""Give a harness CLI its Keychain login inside the fixture home, never the operator's keychain.

Claude Code and Cursor keep their macOS login in the login Keychain and read it with
``/usr/bin/security find-generic-password``. A case used to link the operator's ``Library/Keychains``
into its fixture home so the CLI found that login, which put the operator's login keychain on every
case's search list. Once that keychain locked (sleep, the lock timeout, or a ``securityd`` restart),
each CLI start in each case asked SecurityAgent for an unlock dialog nobody was at the screen to
answer. Each pending dialog holds a ``securityd`` thread, and a run with parallel workers queued
enough of them to reach ``securityd``'s thread limit. The keychain service then stalled for every
program on the Mac, and the Mac's own processes waited on it until ``securityd`` aborted.

Now the case copies only the harness's own login items into the fixture home's keychain, which the
fixture unlocks with no lock timeout (``fixture_keychain``). The CLI finds its login there and the
operator's keychain is not on the case's search list at all. The operator's keychain is read only
when its lock state, which ``SecKeychainGetStatus`` reports without a dialog, says it is unlocked. A
locked keychain seeds nothing: the case runs without the login and fails its authentication, which
the run reports, instead of queuing a dialog. A value read from the operator's keychain is reused for a minute.

A CLI may rotate its refresh token during a case. ``write_back`` copies a changed login back to the
operator's keychain, under a lock and only when the operator's copy did not change meanwhile. If the
keychain is locked or the write fails, the refreshed login is kept in an owner-only file under the
operator's Caches, seeded into later cases, and written back once the keychain is unlocked, so a
rotated token outlives the per-case worker process that received it.

``security -i`` reads its command from standard input, and ``-X`` takes the value as hex, so no
login value ever appears in a process's arguments.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SECURITY = "/usr/bin/security"
TIMEOUT_SECONDS = 5
# Re-read the operator's login once a cached copy is older than this.
CACHE_SECONDS = 60.0
# The CLI's own login items: (service, account). ``None`` is the operator's account name, which is
# how Claude Code files its login.
KEYCHAIN_LOGINS: dict[str, tuple[tuple[str, str | None], ...]] = {
    "claude-code": (("Claude Code-credentials", None),),
    "cursor": (("cursor-access-token", "cursor-user"), ("cursor-refresh-token", "cursor-user")),
}
# `kSecUnlockStateStatus` in <Security/SecKeychain.h>.
_UNLOCKED = 1
_LOCK_WAIT_SECONDS = 30.0
_FRAMEWORKS = "/System/Library/Frameworks/"
KEYCHAIN_LOCKED_REASON = (
    "the operator's login keychain was locked, so the harness login was not copied; unlock it and rerun"
)
_STALE_LOCK_SECONDS = 120.0
_SAVE_WAIT_SECONDS = _STALE_LOCK_SECONDS + _LOCK_WAIT_SECONDS
_MAX_LOGIN_BYTES = 64 * 1024

# The operator's login per (home, service, account): when it was read, and its value.
_cache: dict[tuple[str, str, str], tuple[float, bytes]] = {}
# Refreshed logins not yet written back, shared by every worker process of every run.
_PENDING_NAME = "hol-guard-gauntlet-keychain-login.pending.json"


def operator_login_keychain(home: Path) -> Path:
    return home / "Library" / "Keychains" / "login.keychain-db"


def keychain_unlocked(keychain: Path) -> bool:
    """Whether ``keychain`` is unlocked, asked without any dialog. Anything unclear is locked."""
    if sys.platform != "darwin" or not keychain.is_file():
        return False
    try:
        security = ctypes.CDLL(ctypes.util.find_library("Security") or _FRAMEWORKS + "Security.framework/Security")
        core = ctypes.CDLL(
            ctypes.util.find_library("CoreFoundation") or _FRAMEWORKS + "CoreFoundation.framework/CoreFoundation"
        )
    except OSError:
        return False
    security.SecKeychainOpen.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    security.SecKeychainOpen.restype = ctypes.c_int32
    security.SecKeychainGetStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    security.SecKeychainGetStatus.restype = ctypes.c_int32
    core.CFRelease.argtypes = [ctypes.c_void_p]
    reference = ctypes.c_void_p()
    if security.SecKeychainOpen(os.fsencode(keychain), ctypes.byref(reference)) != 0 or not reference.value:
        return False
    try:
        status = ctypes.c_uint32()
        if security.SecKeychainGetStatus(reference, ctypes.byref(status)) != 0:
            return False
        return bool(status.value & _UNLOCKED)
    finally:
        core.CFRelease(reference)


def _account(account: str | None) -> str:
    if account is not None:
        return account
    import pwd

    return pwd.getpwuid(os.getuid()).pw_name


def _security(home: Path, *argv: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes] | None:
    """Run ``security``; a call still waiting after ``TIMEOUT_SECONDS`` is killed and counts as failed.

    ``security`` cannot turn keychain interaction off, so a keychain that locks between the lock check
    and the call could still raise a dialog. Killing the waiting client ends its request, so such a
    race holds a ``securityd`` thread for seconds, not until someone answers.
    """
    try:
        return subprocess.run(
            (SECURITY, *argv),
            env={**os.environ, "HOME": str(home)},
            input=stdin if stdin is not None else b"",
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None


def read_item(home: Path, keychain: Path, service: str, account: str) -> bytes | None:
    """The item's value from this one keychain only, or ``None``. Never reads a locked keychain."""
    if not keychain_unlocked(keychain):
        return None
    completed = _security(home, "find-generic-password", "-s", service, "-a", account, "-w", str(keychain))
    if completed is None or completed.returncode != 0:
        return None
    value = completed.stdout.rstrip(b"\r\n")
    return value if value and len(value) <= _MAX_LOGIN_BYTES else None


def write_item(home: Path, keychain: Path, service: str, account: str, value: bytes) -> bool:
    """Add or replace the item in this one keychain. The value travels on stdin as hex."""
    if not keychain_unlocked(keychain):
        return False
    command = f'add-generic-password -U -s "{service}" -a "{account}" -X {value.hex()} "{keychain}"\n'
    if _security(home, "-i", stdin=command.encode()) is None:
        return False
    return read_item(home, keychain, service, account) == value


def _pending_path(home: Path) -> Path:
    return home / "Library" / "Caches" / _PENDING_NAME


def load_pending(home: Path) -> dict[tuple[str, str], tuple[bytes, bytes]]:
    """Held refreshes per (service, account): (the operator value they replace, the refreshed value)."""
    path = _pending_path(home)
    try:
        if path.is_symlink():
            return {}
        entries = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    held: dict[tuple[str, str], tuple[bytes, bytes]] = {}
    for entry in entries if isinstance(entries, list) else []:
        try:
            key = (str(entry["service"]), str(entry["account"]))
            held[key] = (bytes.fromhex(entry["original"]), bytes.fromhex(entry["refreshed"]))
        except (KeyError, TypeError, ValueError):
            continue
    return held


def _save_pending(home: Path, held: dict[tuple[str, str], tuple[bytes, bytes]]) -> None:
    """Replace the held-refresh file atomically; only the owner can read it. Call under ``_login_lock``."""
    path = _pending_path(home)
    if not held:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    entries = [
        {"service": service, "account": account, "original": original.hex(), "refreshed": refreshed.hex()}
        for (service, account), (original, refreshed) in held.items()
    ]
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    temporary.unlink(missing_ok=True)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(entries, handle)
    os.replace(temporary, path)


def _operator_value(home: Path, service: str, account: str) -> bytes | None:
    """The operator's current login, read at most once per ``CACHE_SECONDS``.

    A refreshed login that could not be written back yet takes precedence, so later cases keep the
    newest token. Otherwise the value is re-read once the cached copy is older than a typical case,
    so an operator who logs in again between cases is picked up.
    """
    held = load_pending(home).get((service, account))
    if held is not None:
        return held[1]
    key = (str(home), service, account)
    cached = _cache.get(key)
    if cached is not None and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1]
    value = read_item(home, operator_login_keychain(home), service, account)
    if value is not None:
        _cache[key] = (time.monotonic(), value)
    return value


def _flush_pending(home: Path) -> None:
    """Write back refreshed logins that were held while the operator's keychain was locked.

    Anything not written stays in the held-refresh file for a later case or run. A busy lock leaves
    everything held.
    """
    login = operator_login_keychain(home)
    if not load_pending(home) or not keychain_unlocked(login):
        return
    try:
        with _login_lock(home):
            held = load_pending(home)
            for (service, account), (original, refreshed) in list(held.items()):
                current = read_item(home, login, service, account)
                if current is None:
                    continue  # locked or unreadable for now; keep it held
                if current == original and not write_item(home, login, service, account, refreshed):
                    continue
                # Written, or the operator logged in again meanwhile: their newer login wins.
                del held[(service, account)]
                _cache[(str(home), service, account)] = (
                    time.monotonic(),
                    refreshed if current == original else current,
                )
            _save_pending(home, held)
    except TimeoutError:
        return


class KeychainLogin:
    """Copies one harness's Keychain login into a fixture keychain and writes refreshes back."""

    def __init__(self, harness: str, operator_home: Path, fixture_home: Path, fixture_keychain: Path | None):
        self._operator_home = operator_home
        self._fixture_home = fixture_home
        self._fixture_keychain = fixture_keychain
        self._seeded: list[tuple[str, str, bytes]] = []
        self.locked = False
        if sys.platform != "darwin" or fixture_keychain is None:
            return
        items = KEYCHAIN_LOGINS.get(harness, ())
        if not items:
            return
        _flush_pending(operator_home)
        if not keychain_unlocked(operator_login_keychain(operator_home)):
            # A refresh held by an earlier case can still be seeded without the keychain.
            wanted = {(service, _account(account)) for service, account in items}
            self.locked = not wanted & load_pending(operator_home).keys()
            if self.locked:
                return
        for service, account in items:
            name = _account(account)
            value = _operator_value(operator_home, service, name)
            if value is not None and write_item(fixture_home, fixture_keychain, service, name, value):
                self._seeded.append((service, name, value))

    @property
    def seeded(self) -> int:
        return len(self._seeded)

    def write_back(self) -> None:
        """Copy a login the CLI refreshed during the case back to the operator's keychain.

        A refresh is never dropped because the keychain locked during the case or the write failed:
        it goes to an owner-only file under the operator's Caches, which outlives a per-case worker
        process. Later cases and runs seed it and write it back once the keychain is unlocked. Only a
        newer operator login replaces it. The save waits out a stale lock; if it still cannot get the lock it
        raises, so the case reports the failed save.
        """
        if self._fixture_keychain is None:
            return
        refreshes: list[tuple[str, str, bytes, bytes]] = []
        for service, account, original in self._seeded:
            refreshed = read_item(self._fixture_home, self._fixture_keychain, service, account)
            if refreshed is not None and refreshed != original:
                refreshes.append((service, account, original, refreshed))
        if refreshes:
            # Wait past the stale-lock age: a live holder finishes within a few bounded ``security``
            # calls, and a dead one's lock is removed, so the refresh is saved rather than dropped.
            with _login_lock(self._operator_home, wait=_SAVE_WAIT_SECONDS):
                held = load_pending(self._operator_home)
                for service, account, original, refreshed in refreshes:
                    base = held[(service, account)][0] if (service, account) in held else original
                    held[(service, account)] = (base, refreshed)
                _save_pending(self._operator_home, held)
        _flush_pending(self._operator_home)


@contextmanager
def _login_lock(operator_home: Path, wait: float = _LOCK_WAIT_SECONDS) -> Iterator[None]:
    """One writer at a time across parallel workers; mkdir is atomic."""
    lock = operator_home / "Library" / "Caches" / "hol-guard-gauntlet-keychain-login.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + wait
    while True:
        try:
            lock.mkdir(mode=0o700)
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > _STALE_LOCK_SECONDS:
                    lock.rmdir()
                    continue
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise TimeoutError("another Gauntlet worker holds the keychain login lock") from None
            time.sleep(0.05)
    try:
        yield
    finally:
        lock.rmdir()
