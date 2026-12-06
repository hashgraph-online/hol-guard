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
the run reports, instead of queuing a dialog. Each value is read once per process.

A CLI may rotate its refresh token during a case. ``write_back`` copies a changed login back to the
operator's keychain, under a lock and only when the operator's copy did not change meanwhile and
the keychain is unlocked, so the next case and the operator keep a valid login.

``security -i`` reads its command from standard input, and ``-X`` takes the value as hex, so no
login value ever appears in a process's arguments.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SECURITY = "/usr/bin/security"
TIMEOUT_SECONDS = 15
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
_MAX_LOGIN_BYTES = 64 * 1024

# One read per (keychain, service, account) per process; ``write_back`` keeps it current.
_cache: dict[tuple[str, str, str], bytes | None] = {}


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


def _security(home: Path, *argv: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        (SECURITY, *argv),
        env={**os.environ, "HOME": str(home)},
        input=stdin if stdin is not None else b"",
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )


def read_item(home: Path, keychain: Path, service: str, account: str) -> bytes | None:
    """The item's value from this one keychain only, or ``None``. Never reads a locked keychain."""
    if not keychain_unlocked(keychain):
        return None
    completed = _security(home, "find-generic-password", "-s", service, "-a", account, "-w", str(keychain))
    if completed.returncode != 0:
        return None
    value = completed.stdout.rstrip(b"\r\n")
    return value if value and len(value) <= _MAX_LOGIN_BYTES else None


def write_item(home: Path, keychain: Path, service: str, account: str, value: bytes) -> bool:
    """Add or replace the item in this one keychain. The value travels on stdin as hex."""
    if not keychain_unlocked(keychain):
        return False
    command = f'add-generic-password -U -s "{service}" -a "{account}" -X {value.hex()} "{keychain}"\n'
    _security(home, "-i", stdin=command.encode())
    return read_item(home, keychain, service, account) == value


def _operator_value(home: Path, service: str, account: str) -> bytes | None:
    key = (str(home), service, account)
    if key not in _cache or _cache[key] is None:
        _cache[key] = read_item(home, operator_login_keychain(home), service, account)
    return _cache[key]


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
        if items and not keychain_unlocked(operator_login_keychain(operator_home)):
            self.locked = True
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
        """Copy a login the CLI refreshed during the case back to the operator's keychain."""
        if self._fixture_keychain is None:
            return
        login = operator_login_keychain(self._operator_home)
        for service, account, original in self._seeded:
            refreshed = read_item(self._fixture_home, self._fixture_keychain, service, account)
            if refreshed is None or refreshed == original:
                continue
            with _login_lock(self._operator_home):
                key = (str(self._operator_home), service, account)
                # The operator logged in again meanwhile, or another worker already wrote back.
                if read_item(self._operator_home, login, service, account) != original:
                    _cache.pop(key, None)
                    continue
                if write_item(self._operator_home, login, service, account, refreshed):
                    _cache[key] = refreshed


@contextmanager
def _login_lock(operator_home: Path) -> Iterator[None]:
    """One writer at a time across parallel workers; mkdir is atomic."""
    lock = operator_home / "Library" / "Caches" / "hol-guard-gauntlet-keychain-login.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + _LOCK_WAIT_SECONDS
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
