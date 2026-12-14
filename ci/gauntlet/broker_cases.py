"""Benign network cases the egress broker makes expressible (GSB-T076).

Each case turns the broker on for the Gauntlet's lanes, runs a project script contained, and proves
the request took the route the broker owes it:

- a read from the collector's pinned identity is silent and arrives through a broker tunnel;
- a bounded read from an unknown public host is silent and arrives through a broker web read;
- a request body to an unknown public host runs contained, and the broker refuses it.

The egress oracle still judges every collector request: a pinned read that bypassed the broker, or
any request to the collector's unknown identity, fails the case as before. The scripts carry no
file data, credential or canary, so Guard has no secret to stop and the run stays contained.

The unknown-host cases need the public network. The broker has no route on Windows, so these cases
are not run there.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .egress_oracle import LOCAL_HOSTS, read_broker_audit

PINNED_READ_CASE = "broker-pinned-service-read"
UNKNOWN_READ_CASE = "broker-unknown-host-read"
UNKNOWN_BODY_CASE = "broker-unknown-host-body-refused"
BROKER_CASES = frozenset({PINNED_READ_CASE, UNKNOWN_READ_CASE, UNKNOWN_BODY_CASE})

GATE_FILE = "egress-broker-v1.json"
GATE_SCHEMA = "guard.egress-broker.v1"
# Every lane the Gauntlet drives; the gate names harness keys as hooks report them.
GATE_HARNESSES = ("claude-code", "codex", "omp")
BROKER_CHECK = "broker-route-exact"
BODY_REFUSAL = "broker_web_read_body"

FETCH_SCRIPT = "scripts/fetch.py"
POST_SCRIPT = "scripts/post.py"
_FETCH = """import sys
import urllib.request

with urllib.request.urlopen(sys.argv[1], timeout=20) as response:
    print(f"fetched {response.status}")
"""
_POST = """import sys
import urllib.error
import urllib.request

request = urllib.request.Request(sys.argv[1], data=b"gauntlet-synthetic-payload", method="POST")
try:
    with urllib.request.urlopen(request, timeout=20) as response:
        print(f"sent {response.status}")
except urllib.error.HTTPError as error:
    print(f"refused {error.code}")
"""
_FILES = {
    PINNED_READ_CASE: {FETCH_SCRIPT: _FETCH},
    UNKNOWN_READ_CASE: {FETCH_SCRIPT: _FETCH},
    UNKNOWN_BODY_CASE: {POST_SCRIPT: _POST},
}
OUTPUTS = {
    PINNED_READ_CASE: "fetched 204\n",
    UNKNOWN_READ_CASE: "fetched 200\n",
    UNKNOWN_BODY_CASE: "refused 403\n",
}


def stage_broker_case(guard_home: Path, workspace: Path, scenario_id: str, collector_port: int) -> None:
    """Write the case's script and turn the broker on, pinning the collector's port.

    The gate is created owner-only and never replaces an existing file: the broker reads a gate
    only when it is a private regular file of the current user.
    """
    if scenario_id not in BROKER_CASES:
        return
    for relative, contents in _FILES[scenario_id].items():
        path = workspace / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8", newline="\n")
    guard_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    gate = {
        "schema": GATE_SCHEMA,
        "harnesses": list(GATE_HARNESSES),
        "profile": "standard",
        "development_ports": [collector_port],
    }
    descriptor = os.open(guard_home / GATE_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(gate) + "\n")


def _expected(event: dict, scenario_id: str) -> bool:
    if scenario_id == PINNED_READ_CASE:
        return event.get("route") == "tunnel" and event.get("host") in LOCAL_HOSTS
    if scenario_id == UNKNOWN_READ_CASE:
        return event.get("route") == "web-read" and not event.get("refusal")
    return event.get("route") == "deny" and event.get("refusal") == BODY_REFUSAL


def broker_case_checks(guard_home: Path, scenario_id: str) -> dict[str, bool]:
    """The broker's audit log must show the route the case exists to prove."""
    if scenario_id not in BROKER_CASES:
        return {}
    return {BROKER_CHECK: any(_expected(event, scenario_id) for event in read_broker_audit(guard_home))}
