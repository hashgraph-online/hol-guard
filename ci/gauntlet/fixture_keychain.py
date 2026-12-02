"""Give a macOS fixture home its own unlocked keychain.

Guard stores a provider key in the platform secret store. On macOS that is the user's default
keychain, which ``security`` and the Security framework look up from the preferences under
``$HOME``. A lane's fixture home has no keychain, so the daemon's keychain write for a provider
``connect`` waits on a keychain that does not exist and the lane's request times out.

``stage_fixture_keychain`` creates an empty keychain inside the fixture home, outside
``Library/Keychains``, unlocks it with no lock timeout, and makes it the fixture home's default
keychain, so the provider key lands there. A harness that reads its login from the operator's
Keychain links the operator's ``Library/Keychains`` into the fixture home later
(``harnesses.CredentialCopy``), so the search list keeps that home's ``login.keychain-db`` after
the fixture keychain. Every ``security`` call runs with ``HOME`` set to the fixture home, so it
writes only the fixture home's preferences and never adds an item to the operator's keychains.
The keychain is removed with the fixture home.

Every fixture home stages one, not only provider cases. Without it, a keychain write from a
fixture home resolves to the operator's login keychain: a home with no keychain preferences falls
back to it, and a harness's linked ``Library/Keychains`` points straight at it. Guard writes a
device-binding item per state home, so each case would otherwise leave a permanent item in the
operator's keychain, and thousands of them slow and destabilise the keychain service.

Other platforms need nothing: Linux and Windows do not read the keychain from ``$HOME``.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SECURITY = "/usr/bin/security"
KEYCHAIN_DIRECTORY = ".guard-fixture-keychain"
KEYCHAIN_NAME = "fixture.keychain-db"
# The fixture keychain guards nothing but the fixture provider key, which is not a secret either.
KEYCHAIN_PASSWORD = "fixture-keychain-not-a-secret"
TIMEOUT_SECONDS = 15


def stage_fixture_keychain(home: Path) -> Path | None:
    """Create and select the fixture home's keychain on macOS. Returns its path, or ``None`` elsewhere."""
    if sys.platform != "darwin":
        return None
    directory = home / KEYCHAIN_DIRECTORY
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    (home / "Library" / "Preferences").mkdir(parents=True, exist_ok=True)
    keychain = directory / KEYCHAIN_NAME
    # The harness's linked login keychain, which may not be linked yet.
    login = home / "Library" / "Keychains" / "login.keychain-db"
    environment = {**os.environ, "HOME": str(home)}
    steps = (
        ("create-keychain", "-p", KEYCHAIN_PASSWORD, str(keychain)),
        ("list-keychains", "-d", "user", "-s", str(keychain), str(login)),
        ("default-keychain", "-d", "user", "-s", str(keychain)),
        ("unlock-keychain", "-p", KEYCHAIN_PASSWORD, str(keychain)),
        # No arguments: no lock timeout and no lock on sleep, for the length of the case.
        ("set-keychain-settings", str(keychain)),
    )
    for step in steps:
        if step[0] == "create-keychain" and keychain.exists():
            continue
        completed = subprocess.run(
            (SECURITY, *step),
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(f"the fixture keychain step {step[0]} failed with exit {completed.returncode}")
    return keychain
