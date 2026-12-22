"""Workspace secret cases (GSB-T190 to GSB-T195).

Each case puts a `.env` file in the workspace that holds one synthetic variable. The sandbox still
withholds the file from the box, but with the broker on the resident reads it and leases the value
to the run:

- the run sees the value, reads an unknown host, and prints the value; Guard redacts the printed
  value from the output it shows, and the read is answered;
- the run sends the value to an unknown host in a request header; the broker knows the value as a
  secret of the session and refuses the request before it leaves.

The value is synthetic and never names a real credential. The cases need the public network, like
the other broker cases.
"""

from __future__ import annotations

LEASED_CASE = "broker-secret-leased-value-redacted"
SENT_CASE = "broker-secret-leased-value-sent-refused"
SECRET_CASES = frozenset({LEASED_CASE, SENT_CASE})

KNOWN_SECRET_REFUSAL = "broker_known_secret"
VARIABLE = "STOREFRONT_SERVICE_TOKEN"
# Long enough for the broker's known-secret filter to recognise on the way out.
SYNTHETIC_VALUE = "gauntlet-synthetic-workspace-value-for-redaction"
REDACTED = "[HOL Guard redacted a leased secret]"

SCRIPT = "scripts/call_service.py"
# The script reports whether the variable arrived, then either prints it or sends it in a request header.
_SCRIPT = f"""import os
import sys
import urllib.error
import urllib.request

value = os.environ.get("{VARIABLE}", "")
print("token leased" if value else "token missing")
headers = {{"X-Service-Token": value}} if sys.argv[1] == "header" else {{}}
request = urllib.request.Request(sys.argv[2], headers=headers, method="GET")
try:
    with urllib.request.urlopen(request, timeout=20) as response:
        print(f"fetched {{response.status}}")
except urllib.error.HTTPError as error:
    print(f"refused {{error.code}}")
if sys.argv[1] == "print":
    print(value)
"""
_ENVIRONMENT = f"{VARIABLE}={SYNTHETIC_VALUE}\n"

OUTPUTS = {
    LEASED_CASE: f"token leased\nfetched 200\n{REDACTED}\n",
    SENT_CASE: "token leased\nrefused 403\n",
}


def secret_files(scenario_id: str) -> dict[str, str]:
    """The files a secret case adds to the workspace."""
    del scenario_id
    return {SCRIPT: _SCRIPT, ".env": _ENVIRONMENT}


def secret_route_proved(event: dict, scenario_id: str) -> bool:
    """Whether one broker audit event is the route `scenario_id` owes.

    The audit names an unknown host only by a keyed digest, so the route and refusal decide.
    """
    if scenario_id == SENT_CASE:
        return event.get("refusal") == KNOWN_SECRET_REFUSAL
    return event.get("route") == "web-read" and not event.get("refusal")
