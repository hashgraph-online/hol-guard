"""Give a macOS fixture home its own unlocked keychain.

Guard stores a provider key in the platform secret store. On macOS that is the user's default
keychain, which ``security`` and the Security framework look up from the preferences under
``$HOME``. A lane's fixture home has no keychain, so the daemon's keychain write for a provider
``connect`` waits on a keychain that does not exist and the lane's request times out.

``stage_fixture_keychain`` puts an empty keychain inside the fixture home, outside
``Library/Keychains``, unlocks it with no lock timeout, and makes it the fixture home's default
keychain, so the provider key lands there. A harness that reads its login from the operator's
Keychain links the operator's ``Library/Keychains`` into the fixture home later
(``harnesses.CredentialCopy``), so the search list keeps that home's login keychain after the
fixture keychain. Every ``security`` call runs with ``HOME`` set to a lane-owned directory, so it
writes only that directory's preferences and never adds an item to the operator's keychains.
The keychain is removed with the fixture home.

A run stages thousands of homes, and each ``security`` start is a round trip to the keychain
service every other program on the machine shares. So the empty keychain is built once, in the
user's private cache folder where every case process of a run (and later runs) finds it, and each
home gets a copy of that file, a preference file written here in the form ``security`` writes it,
and one ``security`` start to unlock its copy: one start per home where there were five. A copy
keeps the no-timeout setting, which lives in the keychain file.

Every fixture home stages one, not only provider cases. Without it, a keychain write from a
fixture home resolves to the operator's login keychain: a home with no keychain preferences falls
back to it, and a harness's linked ``Library/Keychains`` points straight at it. Guard writes a
device-binding item per state home, so each case would otherwise leave a permanent item in the
operator's keychain, and thousands of them slow and destabilise the keychain service.

Other platforms need nothing: Linux and Windows do not read the keychain from ``$HOME``.
"""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SECURITY = "/usr/bin/security"
KEYCHAIN_DIRECTORY = ".guard-fixture-keychain"
KEYCHAIN_NAME = "fixture.keychain-db"
# The fixture keychain guards nothing but the fixture provider key, which is not a secret either.
KEYCHAIN_PASSWORD = "fixture-keychain-not-a-secret"
TIMEOUT_SECONDS = 15


# The keychain module `security` names in the preferences it writes (the file-based keychain store).
KEYCHAIN_MODULE_GUID = "{87191ca3-0fc9-11d4-849a-000502b52122}"
KEYCHAIN_SUBSERVICE = 6
PREFERENCES = "com.apple.security.plist"
TEMPLATE_DIRECTORY = "hol-guard-fixture-keychain"
# `_CS_DARWIN_USER_CACHE_DIR` in <unistd.h>; Python has no name for it.
DARWIN_USER_CACHE_DIR = 65538

_template: Path | None = None


def _security(home: Path, *step: str) -> None:
    completed = subprocess.run(
        (SECURITY, *step),
        env={**os.environ, "HOME": str(home)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"the fixture keychain step {step[0]} failed with exit {completed.returncode}")


def _cache_directory() -> Path:
    # The per-user cache folder is private to this user and does not move when a case points
    # TMPDIR at its own home, so parallel case processes and later runs reuse one template.
    try:
        cache = os.confstr(DARWIN_USER_CACHE_DIR)
    except (OSError, ValueError):
        cache = None
    return Path(cache or tempfile.gettempdir())


def _template_keychain() -> Path:
    """The empty keychain copied into each home, built once and shared by every case process."""
    global _template
    if _template is not None and _template.is_file():
        return _template
    shared = _cache_directory() / TEMPLATE_DIRECTORY
    template = shared / KEYCHAIN_NAME
    if not template.is_file():
        shared.mkdir(mode=0o700, parents=True, exist_ok=True)
        build = Path(tempfile.mkdtemp(prefix="build-", dir=shared))
        try:
            (build / "Library" / "Preferences").mkdir(parents=True)
            keychain = build / KEYCHAIN_NAME
            _security(build, "create-keychain", "-p", KEYCHAIN_PASSWORD, str(keychain))
            # No arguments: no lock timeout and no lock on sleep, for the length of a case.
            _security(build, "set-keychain-settings", str(keychain))
            # Atomic, so a process racing this one copies either no template or a whole one.
            os.replace(keychain, template)
        finally:
            shutil.rmtree(build, ignore_errors=True)
    _template = template
    return template


def _entry(keychain: Path) -> dict[str, object]:
    return {"DbName": str(keychain), "GUID": KEYCHAIN_MODULE_GUID, "SubserviceType": KEYCHAIN_SUBSERVICE}


def _write_preferences(home: Path, keychain: Path) -> None:
    """Make `keychain` the home's default and first-searched keychain, ahead of its login keychain.

    This is the file `security list-keychains -s` and `security default-keychain -s` write, with the
    paths resolved as they resolve them.
    """
    resolved = home.resolve()
    fixture = resolved / keychain.relative_to(home)
    # The harness's linked login keychain, which may not be linked yet.
    login = resolved / "Library" / "Keychains" / "login.keychain-db"
    preferences = home / "Library" / "Preferences"
    preferences.mkdir(parents=True, exist_ok=True)
    with (preferences / PREFERENCES).open("wb") as handle:
        plistlib.dump(
            {"DLDBSearchList": [_entry(fixture), _entry(login)], "DefaultKeychain": [_entry(fixture)]},
            handle,
            fmt=plistlib.FMT_BINARY,
        )


def stage_fixture_keychain(home: Path) -> Path | None:
    """Create and select the fixture home's keychain on macOS. Returns its path, or ``None`` elsewhere."""
    if sys.platform != "darwin":
        return None
    directory = home / KEYCHAIN_DIRECTORY
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    keychain = directory / KEYCHAIN_NAME
    if not keychain.exists():
        shutil.copyfile(_template_keychain(), keychain)
        keychain.chmod(0o600)
    _write_preferences(home, keychain)
    # The keychain service tracks each file on its own, so a copy starts locked.
    _security(home, "unlock-keychain", "-p", KEYCHAIN_PASSWORD, str(keychain))
    return keychain
