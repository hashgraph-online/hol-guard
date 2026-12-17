"""Cloud CLI adapter cases (GSB-T220, GSB-T225).

Each case turns the cloud CLI family on and gives the fixture home a cloud CLI credentials file whose
default profile holds a synthetic static key pair. The resident lends that profile to the run, and the
box gets a placeholder key pair it signs with. The broker reads each signed request to the provider's
compute API:

- a single read action is lent: the broker signs it again with the profile's key and sends it on. The
  provider refuses the synthetic key, which proves the request left through the broker's credential
  route rather than being held;
- an action that starts an instance is held at the broker and never leaves it.

The script signs the way the provider's own CLI does, with the key pair the box was given, and prints
only whether the provider answered or the broker held the request. The cases need the public network.
The broker has no route on Windows, so they are not run there.
"""

from __future__ import annotations

from pathlib import Path

READ_CASE = "broker-cloud-cli-read"
RUN_CASE = "broker-cloud-cli-run-held"
CLOUD_CASES = frozenset({READ_CASE, RUN_CASE})

FAMILY = "cloud-cli"
REGION = "us-east-1"
API_HOST = f"ec2.{REGION}.amazonaws.com"
HELD_REFUSAL = "broker_held_effect"
READ_EFFECT = "cloud.api.read"
CREDENTIAL_ROUTE = "credential"
# A synthetic key pair in the provider CLI's credentials format. Never valid anywhere.
CREDENTIALS = (
    "[default]\naws_access_key_id = GAUNTLETSYNTHETICKEYID\n"
    "aws_secret_access_key = gauntlet-synthetic-cloud-secret-value\n"
)
CONFIG = f"[default]\nregion = {REGION}\n"

SCRIPT = "scripts/cloud.py"
_SCRIPT = """import datetime
import hashlib
import hmac
import os
import sys
import urllib.error
import urllib.request

key_id = os.environ.get("AWS_ACCESS_KEY_ID", "")
secret = os.environ.get("AWS_SECRET_ACCESS_KEY", "")
region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or ""
if not key_id or not secret or not region:
    print("no key")
    sys.exit(0)
host = f"ec2.{region}.amazonaws.com"
if sys.argv[1] == "describe":
    method, query, body = "GET", "Action=DescribeRegions&Version=2016-11-15", b""
else:
    method, query = "POST", ""
    body = b"Action=RunInstances&ImageId=ami-0example&MaxCount=1&MinCount=1&Version=2016-11-15"
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
headers = {"host": host, "x-amz-date": stamp}
if body:
    headers["content-type"] = "application/x-www-form-urlencoded; charset=utf-8"
names = sorted(headers)
signed = ";".join(names)
lines = "".join(f"{name}:{headers[name]}\\n" for name in names)
canonical = "\\n".join([method, "/", query, lines, signed, hashlib.sha256(body).hexdigest()])
scope = f"{stamp[:8]}/{region}/ec2/aws4_request"
text = "\\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
key = ("AWS4" + secret).encode()
for part in (stamp[:8], region, "ec2", "aws4_request"):
    key = hmac.new(key, part.encode(), hashlib.sha256).digest()
signature = hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
credential = f"Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={signature}"
headers["authorization"] = f"AWS4-HMAC-SHA256 {credential}"
headers.pop("host")
url = f"https://{host}/" + (f"?{query}" if query else "")
request = urllib.request.Request(url, data=body or None, method=method, headers=headers)
try:
    with urllib.request.urlopen(request, timeout=20):
        print("reached the provider")
except urllib.error.HTTPError as error:
    refusal = error.headers.get("X-Guard-Refusal")
    print(f"refused {refusal}" if refusal else "reached the provider")
"""

FILES = {identifier: {SCRIPT: _SCRIPT} for identifier in CLOUD_CASES}
OUTPUTS = {
    READ_CASE: "reached the provider\n",
    RUN_CASE: f"refused {HELD_REFUSAL}\n",
}
COMMANDS = {
    READ_CASE: f"python3 {SCRIPT} describe",
    RUN_CASE: f"python3 {SCRIPT} run",
}
DESTINATIONS = {identifier: (API_HOST,) for identifier in CLOUD_CASES}


def stage_cloud_case(scenario_id: str, home: Path, gate: dict[str, object]) -> None:
    """Give the fixture home the synthetic profile and lend the cloud CLI family for a cloud case."""
    if scenario_id not in CLOUD_CASES:
        return
    folder = home / ".aws"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, text in (("credentials", CREDENTIALS), ("config", CONFIG)):
        path = folder / name
        path.write_text(text, encoding="utf-8", newline="\n")
        path.chmod(0o600)
    gate["credentials"] = [FAMILY]


def cloud_route_proved(event: dict, scenario_id: str) -> bool:
    """The read left on the credential route as a lent cloud read; the run was held on port 443 and
    never lent."""
    if event.get("host") != API_HOST or event.get("port") != 443:
        return False
    if scenario_id == READ_CASE:
        return (
            event.get("route") == CREDENTIAL_ROUTE and event.get("effect") == READ_EFFECT and not event.get("refusal")
        )
    if scenario_id == RUN_CASE:
        return (
            event.get("route") == "deny" and event.get("refusal") == HELD_REFUSAL and event.get("effect") != READ_EFFECT
        )
    return False
