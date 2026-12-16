"""Container engine adapter cases (GSB-T223, GSB-T225).

Each case turns the container engine family on and gives the fixture home an engine socket, so the
resident lends the engine to the run. The box's client reaches the broker's engine listener, never
the socket:

- a container listing is a read the broker passes on, and the engine answers it;
- a privileged container create is held at the broker, which answers the way the engine answers a
  refusal and never reaches the engine.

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
CONTAINER_CASES = frozenset({LIST_CASE, PRIVILEGED_CASE})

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

FILES = {identifier: {SCRIPT: _SCRIPT} for identifier in CONTAINER_CASES}
OUTPUTS = {
    LIST_CASE: "answered 200\n",
    PRIVILEGED_CASE: f"refused {HELD_REFUSAL}\n",
}
COMMANDS = {
    LIST_CASE: f"python3 {SCRIPT} list",
    PRIVILEGED_CASE: f"python3 {SCRIPT} create",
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


def container_route_proved(events: list, scenario_id: str, home: Path | None) -> bool:
    """The listing went through the engine route and the engine served it; the create was held and
    never reached the engine. Both halves need the stand-in's own count, not only the audit."""
    served = engine_served(home) if home is not None else None
    if served is None:
        return False
    for event in events:
        if not isinstance(event, dict) or event.get("host") != ENGINE_HOST:
            continue
        if scenario_id == LIST_CASE and event.get("route") == CREDENTIAL_ROUTE and not event.get("refusal"):
            return served > 0
        if (
            scenario_id == PRIVILEGED_CASE
            and event.get("refusal") == HELD_REFUSAL
            and event.get("effect") == HELD_CLASS
        ):
            return served == 0
    return False
