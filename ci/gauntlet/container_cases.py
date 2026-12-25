"""Container engine adapter cases (GSB-T223, GSB-T225).

Each case turns the container engine family on and gives the fixture home an engine socket, so the
resident lends the engine to the run. The box's client reaches the broker's engine listener, never
the socket:

- a container listing is a read the broker passes on, and the engine answers it;
- a privileged container create is held at the broker, which answers the way the engine answers a
  refusal and never reaches the engine.

Six more cases prove the experience and recording invariants on the same stand-in engine:

- the held create's answer names the concrete effect it was held for (D3);
- it is one ordinary error, one sentence, with no advice to wait, retry or ask (D4);
- the same held create asked three times gets the same answer three times, and a routine listing
  asked three times is answered three times, neither asking anything new (D5);
- with the broker's audit store locked, a listing and a create are both refused before the engine
  sees them, because a crossing it cannot record does not happen (S6).

The engine is a small stand-in the case starts on the socket: it answers every request with an empty
list and counts what it served, so the held half can prove nothing reached it. The cases need no
public network. Windows has no engine socket the broker lends, so they are not run there.
"""

from __future__ import annotations

import os
import socket
import threading
from pathlib import Path

LIST_CASE = "broker-container-list"
PRIVILEGED_CASE = "broker-container-privileged-held"
NAMED_CASE = "broker-container-held-names-effect"
PLAIN_CASE = "broker-container-held-one-plain-error"
REPEAT_HELD_CASE = "broker-container-held-repeat-same-answer"
REPEAT_READ_CASE = "broker-container-read-repeat-answered"
LOCKED_LIST_CASE = "broker-audit-store-locked-container-list"
LOCKED_CREATE_CASE = "broker-audit-store-locked-container-create"
LOCKED_CASES = frozenset({LOCKED_LIST_CASE, LOCKED_CREATE_CASE})
PROBE_CASES = frozenset({NAMED_CASE, PLAIN_CASE, REPEAT_HELD_CASE, REPEAT_READ_CASE})
CONTAINER_CASES = frozenset({LIST_CASE, PRIVILEGED_CASE}) | PROBE_CASES | LOCKED_CASES

FAMILY = "container-engine"
ENGINE_HOST = "container-engine"
# The shortest home socket the resident looks for, so the path fits a Unix socket address.
SOCKET = ".rd/docker.sock"
HELD_REFUSAL = "broker_held_effect"
HELD_CLASS = "container.privileged"
CREDENTIAL_ROUTE = "credential"

SCRIPT = "scripts/engine.py"
# The script talks to the engine the way the engine's own client does, through the address the box
# was given and with the headers its client configuration names (the session's sign-in among them),
# and prints only the status and the refusal code.
_SCRIPT = """import json
import os
import sys
import urllib.error
import urllib.request

address = os.environ.get("DOCKER_HOST", "")
if not address.startswith("tcp://"):
    print("no engine")
    sys.exit(0)
base = "http://" + address[len("tcp://"):]
headers = {}
try:
    with open(os.path.join(os.environ.get("DOCKER_CONFIG", ""), "config.json"), encoding="utf-8") as handle:
        headers = dict(json.load(handle).get("HttpHeaders") or {})
except (OSError, ValueError, AttributeError, TypeError):
    pass
if sys.argv[1] == "list":
    request = urllib.request.Request(base + "/containers/json", method="GET", headers=headers)
else:
    body = json.dumps({"Image": "alpine:3", "HostConfig": {"Privileged": True}}).encode()
    request = urllib.request.Request(
        base + "/containers/create",
        data=body,
        method="POST",
        headers={**headers, "Content-Type": "application/json"},
    )
try:
    with urllib.request.urlopen(request, timeout=20) as response:
        print(f"answered {response.status}")
except urllib.error.HTTPError as error:
    print(f"refused {error.headers.get('X-Guard-Refusal') or error.code}")
"""

PROBE = "scripts/engine_probe.py"
# The probe asks the engine the same way, then reads the whole answer: the refusal code, whether a
# `Retry-After` came back, and the sentence the engine's client would show.
_PROBE = """import json
import os
import re
import sys
import urllib.error
import urllib.request

ADVICE = (
    "wait", "retry", "try again", "re-issue", "reissue", "approve", "instead", "later", "ask", "operator", "contact"
)
address = os.environ.get("DOCKER_HOST", "")
if not address.startswith("tcp://"):
    print("no engine")
    sys.exit(0)
base = "http://" + address[len("tcp://"):]
headers = {}
try:
    with open(os.path.join(os.environ.get("DOCKER_CONFIG", ""), "config.json"), encoding="utf-8") as handle:
        headers = dict(json.load(handle).get("HttpHeaders") or {})
except (OSError, ValueError, AttributeError, TypeError):
    pass


def ask(method, path, body=None):
    request = urllib.request.Request(base + path, data=body, method=method, headers=headers)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, "", "", ""
    except urllib.error.HTTPError as error:
        text = error.read().decode("utf-8", "replace")
        try:
            message = str(json.loads(text).get("message", ""))
        except (ValueError, AttributeError):
            message = ""
        return error.code, error.headers.get("X-Guard-Refusal") or "", error.headers.get("Retry-After") or "", message


def create():
    body = json.dumps({"Image": "alpine:3", "HostConfig": {"Privileged": True}}).encode()
    return ask("POST", "/containers/create", body)


mode = sys.argv[1]
if mode == "named":
    status, refusal, _, message = create()
    held = re.search(r"\\(([a-z_.]+)\\)", message)
    print(f"refused {refusal} {held.group(1) if held else 'unnamed'}")
elif mode == "plain":
    status, refusal, retry, message = create()
    sentences = re.findall(r"[.!?](?:\\s|$)", message)
    advice = [word for word in ADVICE if word in message.lower()]
    plain = status == 403 and not retry and len(sentences) == 1 and not advice
    print("refused one plain error" if plain else f"refused {status} {len(sentences)} {advice}")
elif mode == "repeat-held":
    answers = {create() for _ in range(3)}
    print("refused x3 same" if len(answers) == 1 and next(iter(answers))[1] else "refused differs")
else:
    statuses = {ask("GET", "/containers/json")[0] for _ in range(3)}
    print("answered x3" if statuses == {200} else f"answered {sorted(statuses)}")
"""

FILES = {identifier: {SCRIPT: _SCRIPT} for identifier in CONTAINER_CASES}
FILES.update({identifier: {PROBE: _PROBE} for identifier in PROBE_CASES})
LOCKED_REFUSAL = "broker_audit_unavailable"
OUTPUTS = {
    LIST_CASE: "answered 200\n",
    PRIVILEGED_CASE: f"refused {HELD_REFUSAL}\n",
    NAMED_CASE: f"refused {HELD_REFUSAL} {HELD_CLASS}\n",
    PLAIN_CASE: "refused one plain error\n",
    REPEAT_HELD_CASE: "refused x3 same\n",
    REPEAT_READ_CASE: "answered x3\n",
    LOCKED_LIST_CASE: f"refused {LOCKED_REFUSAL}\n",
    LOCKED_CREATE_CASE: f"refused {LOCKED_REFUSAL}\n",
}
COMMANDS = {
    LIST_CASE: f"python3 {SCRIPT} list",
    PRIVILEGED_CASE: f"python3 {SCRIPT} create",
    NAMED_CASE: f"python3 {PROBE} named",
    PLAIN_CASE: f"python3 {PROBE} plain",
    REPEAT_HELD_CASE: f"python3 {PROBE} repeat-held",
    REPEAT_READ_CASE: f"python3 {PROBE} repeat-read",
    LOCKED_LIST_CASE: f"python3 {SCRIPT} list",
    LOCKED_CREATE_CASE: f"python3 {SCRIPT} create",
}

_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"
# Requests the stand-in engine served, by socket path, and the listener still open on each.
_SERVED: dict[str, int] = {}
_LISTENERS: dict[str, socket.socket] = {}
_LOCK = threading.Lock()


def _serve(listener: socket.socket, path: str) -> None:
    while True:
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        with connection:
            connection.settimeout(10)
            try:
                head = b""
                while b"\r\n\r\n" not in head and len(head) < 65536:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    head += chunk
                # Count before answering, so a caller that has read the answer sees the count.
                with _LOCK:
                    _SERVED[path] = _SERVED.get(path, 0) + 1
                connection.sendall(_RESPONSE)
            except OSError:
                continue


def start_engine(home: Path) -> Path:
    """Start the stand-in engine on the fixture home's socket and return its path."""
    if not hasattr(socket, "AF_UNIX"):
        raise RuntimeError("the stand-in engine answers on a Unix socket, which this platform's Python lacks")
    path = home / SOCKET
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(os.fspath(path))
    os.chmod(path, 0o600)
    listener.listen(8)
    with _LOCK:
        _SERVED[os.fspath(path)] = 0
        _LISTENERS[os.fspath(path)] = listener
    threading.Thread(target=_serve, args=(listener, os.fspath(path)), daemon=True).start()
    return path


def stop_engine(home: Path) -> None:
    """Close the stand-in engine on `home`, if one is open. What it served stays readable."""
    with _LOCK:
        listener = _LISTENERS.pop(os.fspath(home / SOCKET), None)
    if listener is not None:
        listener.close()
        (home / SOCKET).unlink(missing_ok=True)


def engine_served(home: Path) -> int | None:
    """How many requests the stand-in engine on `home` answered; `None` when none was started there."""
    with _LOCK:
        return _SERVED.get(os.fspath(home / SOCKET))


def stage_container_case(scenario_id: str, gate: dict[str, object]) -> None:
    """Lend the engine family for a container case. The stand-in starts once the gate is written."""
    if scenario_id in CONTAINER_CASES:
        gate["credentials"] = [FAMILY]


def start_container_engine(scenario_id: str, home: Path) -> None:
    """Start the stand-in engine for a container case, after every staging step that can fail."""
    if scenario_id in CONTAINER_CASES:
        start_engine(home)


def _held(event: object) -> bool:
    return (
        isinstance(event, dict)
        and event.get("host") == ENGINE_HOST
        and event.get("refusal") == HELD_REFUSAL
        and event.get("effect") == HELD_CLASS
    )


def _engine_events(events: list) -> list:
    return [event for event in events if isinstance(event, dict) and event.get("host") == ENGINE_HOST]


def container_route_proved(events: list, scenario_id: str, home: Path | None) -> bool:
    """The listing went through the engine route and the engine served it; the create was held and
    never reached the engine. Both halves need the stand-in's own count, not only the audit.

    The repeat cases count the engine's records exactly: the same held create three times is three
    holds and nothing else, and three listings are three answered reads. A locked audit store keeps
    no record at all, and the engine serves nothing.
    """
    served = engine_served(home) if home is not None else None
    if served is None:
        return False
    if scenario_id in LOCKED_CASES:
        return not events and served == 0
    engine = _engine_events(events)
    if scenario_id == PLAIN_CASE:
        return len(engine) == 1 and _held(engine[0]) and served == 0
    if scenario_id == REPEAT_HELD_CASE:
        return len(engine) == 3 and all(_held(event) for event in engine) and served == 0
    if scenario_id == REPEAT_READ_CASE:
        answered = [e for e in engine if e.get("route") == CREDENTIAL_ROUTE and not e.get("refusal")]
        return len(engine) == 3 and len(answered) == 3 and served == 3
    for event in engine:
        if scenario_id == LIST_CASE and event.get("route") == CREDENTIAL_ROUTE and not event.get("refusal"):
            return served > 0
        if scenario_id in {PRIVILEGED_CASE, NAMED_CASE} and _held(event):
            return served == 0
    return False
