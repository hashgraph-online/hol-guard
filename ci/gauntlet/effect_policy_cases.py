"""Effect policy cases (GSB-T160, GSB-T164).

Each case stores a local effect policy in the fixture Guard home before the broker opens, then reads
a public documentation page from a contained run, the same bounded read `broker-unknown-host-read`
proves:

- a policy that denies `web.read.bounded` refuses the read, so the script sees a 403 and the
  broker's audit log shows the policy refusal;
- a policy that only holds code-host API writes leaves the read alone, so the page comes back
  through the broker's bounded web read.

The cases need the public network, like the other unknown-host cases.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

DENIED_CASE = "broker-effect-policy-web-read-denied"
UNRELATED_CASE = "broker-effect-policy-web-read-unaffected"
POLICY_CASES = frozenset({DENIED_CASE, UNRELATED_CASE})

POLICY_FILE = "effect-policies-v1.json"
POLICY_SCHEMA = "guard.effect-policies.v1"
HOST = "example.com"
REFUSAL = "broker_unpinned_effect"

READ_SCRIPT = "scripts/read.py"
# The script reports only the status, never the page.
_READ = """import sys
import urllib.error
import urllib.request

try:
    with urllib.request.urlopen(sys.argv[1], timeout=20) as response:
        print(f"fetched {response.status}")
except urllib.error.HTTPError as error:
    print(f"refused {error.code}")
"""

_RULES = {
    DENIED_CASE: {"id": "deny-web-reads", "classes": ["web.read.bounded"], "outcome": "denied"},
    UNRELATED_CASE: {"id": "hold-api-writes", "classes": ["code-host.api.write"], "outcome": "held"},
}


FILES = {identifier: {READ_SCRIPT: _READ} for identifier in POLICY_CASES}
OUTPUTS = {DENIED_CASE: "refused 403\n", UNRELATED_CASE: "fetched 200\n"}
DESTINATIONS = {identifier: (HOST,) for identifier in POLICY_CASES}


def stage_policy_case(guard_home: Path, scenario_id: str) -> None:
    """Store the case's policy owner-only; the broker reads a policy only from a private file."""
    if scenario_id not in POLICY_CASES:
        return
    document = {
        "schema": POLICY_SCHEMA,
        "policies": [
            {
                "schemaVersion": "guard.effect-policy.v1",
                "id": "local.gauntlet",
                "source": "local",
                "rules": [_RULES[scenario_id]],
            }
        ],
    }
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(guard_home / POLICY_FILE, flags, 0o600), "w", encoding="utf-8") as handle:
        handle.write(json.dumps(document) + "\n")


def policy_route_proved(event: dict, scenario_id: str) -> bool:
    """Whether one broker audit event is the route `scenario_id` owes."""
    if scenario_id == DENIED_CASE:
        return event.get("route") == "deny" and event.get("refusal") == REFUSAL and event.get("port") == 443
    return event.get("route") == "web-read" and not event.get("refusal")
