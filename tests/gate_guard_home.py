"""Choose the Guard home the native gates run with, so one address always gets one answer.

A Guard home with no recorded daemon port is judged against the ports a daemon started there would
try: 25 in a row, placed by a hash of the home's path. The gates never start a daemon, and their
path changes with the pytest worker and with how often a fixture was built, so about one build in
forty put a case's own `http://localhost:5173` among those ports and the case was refused as
Guard's approval center. The gates pick a folder name whose ports no case uses. The refusal itself
is unchanged, and `browser_guard_origin_tests.rs` covers it.
"""

from __future__ import annotations

import hashlib
import re
from functools import cache
from pathlib import Path, PurePath

# As in `rust/crates/guard-command/src/browser_guard_origin.rs`.
DAEMON_DEFAULT_PORT = 4781
_PORT_RANGE = 1000
_CANDIDATE_WINDOW = 25

_CASES = Path(__file__).parent / "fixtures" / "benign_false_positive_gate.json"
_LOOPBACK_PORT = re.compile(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):(\d{1,5})")


def _hashed_spelling(guard_home: PurePath) -> str:
    """The home as the runtime hashes it: Rust's resolved spelling without its `\\\\?\\` prefix."""
    text = str(guard_home)
    if text.startswith("\\\\?\\"):
        return text[4:]
    # Rust resolves a network share to `\\?\UNC\server\share`, so `UNC` stays after the prefix goes.
    return f"UNC\\{text[2:]}" if text.startswith("\\\\") else text


def candidate_ports(guard_home: PurePath) -> frozenset[int]:
    """The ports a daemon for `guard_home`, an already resolved path, would try.

    A path that is not valid Unicode raises: the runtime would hash other bytes for it.
    """
    spelled = _hashed_spelling(guard_home).encode("utf-8", "strict")
    offset = int.from_bytes(hashlib.sha256(spelled).digest()[:4], "big")
    return frozenset(DAEMON_DEFAULT_PORT + (offset + step) % _PORT_RANGE for step in range(_CANDIDATE_WINDOW))


@cache
def case_ports() -> frozenset[int]:
    """The loopback ports the gate cases name, without the one Guard always holds."""
    named = _LOOPBACK_PORT.findall(_CASES.read_text(encoding="utf-8"))
    return frozenset(int(port) for port in named) - {DAEMON_DEFAULT_PORT}


def gate_guard_home(root: Path) -> Path:
    """The Guard home under `root`, a resolved path, whose candidate ports no case names."""
    names = ("guard-home", *(f"guard-home-{number}" for number in range(2, 100)))
    for name in names:
        if case_ports().isdisjoint(candidate_ports(root / name)):
            return root / name
    raise AssertionError("every Guard home name leaves a gate case on a daemon port")
