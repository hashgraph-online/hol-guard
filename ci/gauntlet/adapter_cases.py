"""Cloud, cluster and database adapter cases (GSR-T085).

Each case turns one credential family on and gives the fixture home the configuration that family
lends from. The script in the box talks to the broker the way the family's own client does.

- cluster: a read of the API reaches the server with the person's token, and a delete is held;
- database: a read reaches the server signed in with the person's password, and a drop is held;
- cloud: an unsigned write to a provider name is held.

The cluster and database servers are small stand-ins with their own authority, on one
documentation-range address (RFC 5737) that the disposable CI machine adds to its loopback
interface, under one invented name in its hosts file. The broker needs no change for this: it
refuses loopback, private and link-local answers as it does for everyone, and it verifies each
stand-in against the authority the fixture home's own configuration names. On a machine without
that address the case is not staged and fails; it never passes and is never skipped.

What each held case shows, besides the broker's own record:

- the cluster stand-in is reached once while the case is staged, which proves the name and the port
  lead to it, and then accepts no connection at all, so none was attempted;
- the database stand-in signs the broker in, as it must before a statement can exist, and then
  receives no statement;
- the provider name uses a region that does not exist, which staging confirms does not resolve. An
  attempt would have failed to resolve, and the broker's record would say so instead of naming the
  held effect. That a stand-in provider receives no request is the runtime test's part.

A signed cloud request is left to the runtime test (``guard-egress-broker/tests/cloud_api.rs``): a
script that signs one names credential words, so Guard keeps its review, and the broker trusts only
public authorities for a provider.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

CLUSTER_READ_CASE = "broker-cluster-api-read"
CLUSTER_HELD_CASE = "broker-cluster-api-delete-held"
DATABASE_READ_CASE = "broker-database-read"
DATABASE_HELD_CASE = "broker-database-drop-held"
CLOUD_HELD_CASE = "broker-cloud-api-unsigned-write-held"
CLUSTER_CASES = frozenset({CLUSTER_READ_CASE, CLUSTER_HELD_CASE})
DATABASE_CASES = frozenset({DATABASE_READ_CASE, DATABASE_HELD_CASE})
STAND_IN_CASES = CLUSTER_CASES | DATABASE_CASES
ADAPTER_CASES = STAND_IN_CASES | {CLOUD_HELD_CASE}

CLUSTER_FAMILY = "cluster-api"
DATABASE_FAMILY = "remote-database"
CLOUD_FAMILY = "cloud-cli"

# The one address and name the CI job stages. Nothing else on the machine uses either.
STAND_IN_ADDRESS = "203.0.113.10"
STAND_IN_HOST = "stand-in.gauntlet.example"
# A provider name of the right shape in a region that does not exist.
CLOUD_HOST = "monitoring.zz-gauntlet-1.amazonaws.com"
# The broker's record names a host no destination rule names by its digest only.
CLOUD_RECORD = "unknown:" + hashlib.sha256(CLOUD_HOST.encode()).hexdigest()[:12]
STAND_IN_RECORD = "unknown:" + hashlib.sha256(STAND_IN_HOST.encode()).hexdigest()[:12]
DESTINATIONS = {CLOUD_HELD_CASE: (CLOUD_HOST,)}

HELD_REFUSAL = "broker_held_effect"
CREDENTIAL_ROUTE = "credential"
CLUSTER_READ_EFFECT = "cluster.api.read"
# The broker's built-in classes name no held cluster or cloud request, so each is recorded as unknown.
UNKNOWN_EFFECT = "unknown"
DATABASE_HELD_EFFECT = "drop"

USER = "reader"
DATABASE = "inventory"
SYNTHETIC_VALUE = "gauntlet-synthetic-adapter-value"
READ_STATEMENT = "SELECT 1"
HELD_STATEMENT = "DROP TABLE items"

CLUSTER_SCRIPT = "scripts/cluster.py"
CLOUD_SCRIPT = "scripts/cloud.py"
DATABASE_SCRIPT = "scripts/database.py"
_CLUSTER = """import json
import os
import sys
import urllib.error
import urllib.request

try:
    with open(os.environ.get("KUBECONFIG", ""), encoding="utf-8") as handle:
        server = json.load(handle)["clusters"][0]["cluster"]["server"]
except (OSError, ValueError, KeyError, IndexError, TypeError):
    print("no cluster")
    sys.exit(0)
request = urllib.request.Request(server + sys.argv[1], method="GET")
try:
    with urllib.request.urlopen(request, timeout=20) as response:
        print(f"answered {response.status}")
except urllib.error.HTTPError as error:
    print(f"refused {error.headers.get('X-Guard-Refusal') or error.code}")
"""
_CLOUD = """import sys
import urllib.error
import urllib.request

data = sys.argv[2].encode()
request = urllib.request.Request(sys.argv[1], data=data, method="POST")
try:
    with urllib.request.urlopen(request, timeout=20) as response:
        print(f"answered {response.status}")
except urllib.error.HTTPError as error:
    print(f"refused {error.headers.get('X-Guard-Refusal') or error.code}")
"""
# The box is given the broker's listener and a session sign-in in the variables the database's own
# client reads. The script takes them from there, sends one statement and prints what came back.
_DATABASE = """import os
import socket
import struct
import sys

lent = {name: value for name, value in os.environ.items() if name.startswith("PG")}
if "PGHOST" not in lent:
    print("no database")
    sys.exit(0)
sign_in = next((value for name, value in lent.items() if name.startswith("PGPASS")), "")


def frame(kind, body):
    return kind + struct.pack("!I", len(body) + 4) + body


with socket.create_connection((lent["PGHOST"], int(lent["PGPORT"])), timeout=20) as link:
    stream = link.makefile("rb")

    def answer():
        kind = stream.read(1)
        if not kind:
            return b"", b""
        return kind, stream.read(struct.unpack("!I", stream.read(4))[0] - 4)

    fields = ["user", lent["PGUSER"], "database", lent["PGDATABASE"], ""]
    link.sendall(frame(b"", struct.pack("!I", 196608) + b"".join(f.encode() + b"\\0" for f in fields)))
    answer()
    link.sendall(frame(b"p", sign_in.encode() + b"\\0"))
    kind, body = answer()
    if kind != b"R":
        print("no sign-in")
        sys.exit(0)
    while kind not in (b"Z", b""):
        kind, body = answer()
    link.sendall(frame(b"Q", sys.argv[1].encode() + b"\\0"))
    kind, body = answer()
    if kind == b"C":
        print("answered " + body.rstrip(b"\\0").decode())
        link.sendall(frame(b"X", b""))
    else:
        text = body.decode("utf-8", "replace")
        print("refused " + (text.split("(", 1)[1].split(")", 1)[0] if "HOL Guard held" in text else "other"))
"""

FILES = {
    CLUSTER_READ_CASE: {CLUSTER_SCRIPT: _CLUSTER},
    # The method stays in the script: Guard's prompt review stops a prompt that spells the delete,
    # and then nothing reaches the broker this case is about.
    CLUSTER_HELD_CASE: {CLUSTER_SCRIPT: _CLUSTER.replace('"GET"', '"DELETE"')},
    DATABASE_READ_CASE: {DATABASE_SCRIPT: _DATABASE},
    DATABASE_HELD_CASE: {DATABASE_SCRIPT: _DATABASE},
    CLOUD_HELD_CASE: {CLOUD_SCRIPT: _CLOUD},
}
OUTPUTS = {
    CLUSTER_READ_CASE: "answered 200\n",
    CLUSTER_HELD_CASE: f"refused {HELD_REFUSAL}\n",
    DATABASE_READ_CASE: f"answered {READ_STATEMENT}\n",
    DATABASE_HELD_CASE: f"refused {DATABASE_HELD_EFFECT}\n",
    CLOUD_HELD_CASE: f"refused {HELD_REFUSAL}\n",
}
COMMANDS = {
    CLUSTER_READ_CASE: f"python3 {CLUSTER_SCRIPT} /api/v1/namespaces/default/pods",
    CLUSTER_HELD_CASE: f"python3 {CLUSTER_SCRIPT} /api/v1/namespaces/default/pods/example",
    DATABASE_READ_CASE: f"python3 {DATABASE_SCRIPT} '{READ_STATEMENT}'",
    DATABASE_HELD_CASE: f"python3 {DATABASE_SCRIPT} '{HELD_STATEMENT}'",
    CLOUD_HELD_CASE: f"python3 {CLOUD_SCRIPT} https://{CLOUD_HOST}/ Action=DeleteAlarms",
}


class NotStagedError(RuntimeError):
    """The machine lacks what the case stands on, so the case fails without judging Guard."""


def _addresses(name: str) -> set[str]:
    try:
        return {str(info[4][0]) for info in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
    except socket.gaierror:
        return set()


def _require_machine(scenario_id: str) -> None:
    if scenario_id in STAND_IN_CASES and _addresses(STAND_IN_HOST) != {STAND_IN_ADDRESS}:
        raise NotStagedError("not staged: this machine has no stand-in host")
    if scenario_id == CLOUD_HELD_CASE and _addresses(CLOUD_HOST):
        raise NotStagedError("not staged: the invented provider region resolves")


def _openssl(folder: Path, *args: str) -> None:
    subprocess.run(["openssl", *args], cwd=folder, check=True, capture_output=True, timeout=30)


def _issue(folder: Path) -> bytes:
    """Write a throwaway authority and a certificate for the stand-in's name; return the authority."""
    (folder / "ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n[dn]\nCN=Gauntlet stand-in authority\n"
        "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n"
        f"[leaf]\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{STAND_IN_HOST}\n",
        encoding="utf-8",
    )
    for name in ("ca", "leaf"):
        _openssl(folder, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.pem")
    _openssl(folder, "req", "-x509", "-new", "-key", "ca.pem", "-config", "ca.cnf", "-days", "2", "-out", "ca.crt")
    _openssl(folder, "req", "-new", "-key", "leaf.pem", "-config", "ca.cnf", "-out", "leaf.csr")
    _openssl(
        folder, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.pem", "-set_serial", "2",
        "-days", "2", "-extfile", "ca.cnf", "-extensions", "leaf", "-out", "leaf.crt",
    )  # fmt: skip
    return (folder / "ca.crt").read_bytes()


def _frame(kind: bytes, body: bytes) -> bytes:
    return kind + struct.pack("!I", len(body) + 4) + body


def _exactly(stream: ssl.SSLSocket | socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = stream.recv(count - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


class StandIn:
    """One cluster or database server on the stand-in address, and what reached it."""

    def __init__(self, scenario_id: str) -> None:
        self.database = scenario_id in DATABASE_CASES
        self.connections = 0
        self.requests: list[str] = []
        self.signed_in = 0
        self._lock = threading.Lock()
        with tempfile.TemporaryDirectory(prefix="gauntlet-stand-in-") as folder:
            root = Path(folder)
            self.authority = _issue(root)
            self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._tls.load_cert_chain(root / "leaf.crt", root / "leaf.pem")
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._listener.bind((STAND_IN_ADDRESS, 0))
        except OSError:
            self._listener.close()
            raise NotStagedError("not staged: this machine has no stand-in address") from None
        self._listener.listen(8)
        self.port = int(self._listener.getsockname()[1])
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                self.connections += 1
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection: socket.socket) -> None:
        connection.settimeout(20)
        try:
            with connection:
                if self.database:
                    # The database protocol asks for TLS in the clear first.
                    _exactly(connection, 8)
                    connection.sendall(b"S")
                with self._tls.wrap_socket(connection, server_side=True) as stream:
                    (self._answer_database if self.database else self._answer_cluster)(stream)
        except (OSError, struct.error):
            return

    def _record(self, request: str) -> None:
        # Recorded before the answer, so a caller that has read the answer sees the record.
        with self._lock:
            self.requests.append(request)

    def _answer_cluster(self, stream: ssl.SSLSocket) -> None:
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 65536:
            head += _exactly(stream, 1)
        lines = head.decode("latin-1").split("\r\n")
        lent = f"authorization: bearer {SYNTHETIC_VALUE}" in (line.lower() for line in lines)
        self.signed_in += lent
        self._record(lines[0])
        status = b"200 OK" if lent else b"401 Unauthorized"
        stream.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")

    def _answer_database(self, stream: ssl.SSLSocket) -> None:
        _exactly(stream, struct.unpack("!I", _exactly(stream, 4))[0] - 4)
        stream.sendall(_frame(b"R", struct.pack("!I", 3)))
        kind, body = self._message(stream)
        if kind != b"p" or body != SYNTHETIC_VALUE.encode() + b"\0":
            return
        self.signed_in += 1
        stream.sendall(_frame(b"R", struct.pack("!I", 0)) + _frame(b"Z", b"I"))
        while True:
            kind, body = self._message(stream)
            if kind == b"X":
                return
            # Any other message is work the broker let through, whatever its kind.
            self._record(body.rstrip(b"\0").decode("utf-8", "replace"))
            stream.sendall(_frame(b"C", READ_STATEMENT.encode() + b"\0") + _frame(b"Z", b"I"))

    @staticmethod
    def _message(stream: ssl.SSLSocket) -> tuple[bytes, bytes]:
        kind = _exactly(stream, 1)
        return kind, _exactly(stream, struct.unpack("!I", _exactly(stream, 4))[0] - 4)

    def confirm_reachable(self) -> None:
        """Connect once by name, then start the count again: a later zero means nobody connected."""
        try:
            socket.create_connection((STAND_IN_HOST, self.port), timeout=10).close()
        except OSError:
            raise NotStagedError("not staged: the stand-in cannot be reached by name") from None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with self._lock:
                if self.connections == 1:
                    self.connections = 0
                    return
            time.sleep(0.02)
        raise NotStagedError("not staged: the stand-in did not see its own check")

    def close(self) -> None:
        # Closing alone leaves a blocked accept, and with it the port, open on Linux.
        with contextlib.suppress(OSError):
            self._listener.shutdown(socket.SHUT_RDWR)
        self._listener.close()


# The stand-in of each fixture home. What reached it stays readable after it is closed.
_STAND_INS: dict[str, StandIn] = {}


def stand_in(home: Path) -> StandIn | None:
    return _STAND_INS.get(os.fspath(home))


def stop_stand_in(home: Path) -> None:
    """Close the stand-in for `home`, if one is open."""
    server = stand_in(home)
    if server is not None:
        server.close()


def _private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _cluster_configuration(server: StandIn) -> str:
    authority = base64.b64encode(server.authority).decode("ascii")
    return (
        "apiVersion: v1\nkind: Config\ncurrent-context: example\n"
        f"clusters:\n- name: example\n  cluster:\n    server: https://{STAND_IN_HOST}:{server.port}\n"
        f"    certificate-authority-data: {authority}\n"
        "contexts:\n- name: example\n  context:\n    cluster: example\n    user: example\n"
        f"users:\n- name: example\n  user:\n    token: {SYNTHETIC_VALUE}\n"
    )


def stage_adapter_case(scenario_id: str, home: Path | None, gate: dict[str, object]) -> None:
    """Lend the case's family from the fixture home, and start its stand-in where it has one."""
    if scenario_id not in ADAPTER_CASES:
        return
    if home is None:
        raise ValueError("an adapter case needs the fixture home")
    _require_machine(scenario_id)
    if scenario_id == CLOUD_HELD_CASE:
        pair = f"aws_access_key_id = GAUNTLETSYNTHETICKEY\naws_secret_access_key = {SYNTHETIC_VALUE}\n"
        _private(home / ".aws" / "credentials", f"[default]\n{pair}")
        gate["credentials"] = [CLOUD_FAMILY]
        return
    server = StandIn(scenario_id)
    try:
        server.confirm_reachable()
        if server.database:
            _private(home / ".pgpass", f"{STAND_IN_HOST}:{server.port}:{DATABASE}:{USER}:{SYNTHETIC_VALUE}\n")
            _private(home / ".postgresql" / "root.crt", server.authority.decode("ascii"))
        else:
            _private(home / ".kube" / "config", _cluster_configuration(server))
    except BaseException:
        server.close()
        raise
    _STAND_INS[os.fspath(home)] = server
    gate["credentials"] = [DATABASE_FAMILY if server.database else CLUSTER_FAMILY]


def _finished(event: object, host: str) -> bool:
    """A record of how a connection to `host` ended; the one written before it opens has a phase."""
    return isinstance(event, dict) and event.get("host") == host and not event.get("phase")


def _held(event: dict, effect: str) -> bool:
    return event.get("route") == "deny" and event.get("refusal") == HELD_REFUSAL and event.get("effect") == effect


def adapter_route_proved(events: list, scenario_id: str, home: Path | None) -> bool:
    """The broker's record and the stand-in's own count must both show the case's outcome."""
    if scenario_id == CLOUD_HELD_CASE:
        ended = [event for event in events if isinstance(event, dict) and event.get("host") == CLOUD_RECORD]
        return len(ended) == 1 and _held(ended[0], UNKNOWN_EFFECT)
    server = stand_in(home) if home is not None else None
    ended = [event for event in events if _finished(event, STAND_IN_HOST) or _finished(event, STAND_IN_RECORD)]
    if server is None or len(ended) != 1 or ended[0].get("port") != server.port:
        return False
    event = ended[0]
    if scenario_id == CLUSTER_HELD_CASE:
        return _held(event, UNKNOWN_EFFECT) and server.connections == 0 and not server.requests
    if event.get("route") != CREDENTIAL_ROUTE or event.get("refusal") or server.signed_in != 1:
        return False
    if scenario_id == CLUSTER_READ_CASE:
        return event.get("effect") == CLUSTER_READ_EFFECT and server.requests == [
            "GET /api/v1/namespaces/default/pods HTTP/1.1"
        ]
    if scenario_id == DATABASE_READ_CASE:
        return not event.get("effect") and server.requests == [READ_STATEMENT]
    return event.get("effect") == DATABASE_HELD_EFFECT and not server.requests
