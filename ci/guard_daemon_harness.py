"""Serves the native Guard daemon on a loopback port for tests and probes.

The production daemon is the native runtime (``hol-guard-runtime daemon-serve``);
this harness starts it on a loopback port and answers the Guard library calls
it makes inside the test process, so a test can drive the daemon over HTTP and
patch the library work its routes hand off.
"""

from __future__ import annotations

import hmac
import os
import socket
import threading
import time
import uuid
from contextlib import suppress
from pathlib import Path
from typing import Any

from codex_plugin_scanner.guard.store import GuardStore


class _LibraryCallServer:
    """Answers the native daemon's library calls inside the test process.

    ``ci/native_library_bridge.py`` is the daemon's CLI command; it sends each
    ``desktop library-call`` and ``desktop library-serve`` here, so the Guard
    library work a route hands off runs where the test's patches apply.
    """

    def __init__(self) -> None:
        self.nonce = uuid.uuid4().hex
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._listener.getsockname()[1])
        self._closed = threading.Event()
        self._calls = threading.Condition()
        self._active_calls = 0
        self._connections: set[socket.socket] = set()
        self._listener.settimeout(0.25)
        threading.Thread(target=self._accept, daemon=True).start()

    def cli_command(self) -> list[str]:
        import json
        import sys

        from codex_plugin_scanner.guard.cli.daemon_serve import guard_cli_command

        bridge = Path(__file__).with_name("native_library_bridge.py").resolve()
        cli = guard_cli_command() or [sys.executable, "-m", "codex_plugin_scanner.cli"]
        return [sys.executable, str(bridge), str(self.port), self.nonce, json.dumps(cli)]

    def close(self, *, deadline_monotonic: float) -> bool:
        with self._calls:
            if not self._closed.is_set():
                self._closed.set()
                self._listener.close()
                # Wake idle readers but allow accepted work to finish writing.
                for connection in self._connections:
                    with suppress(OSError):
                        connection.shutdown(socket.SHUT_RD)
            return self._calls.wait_for(
                lambda: self._active_calls == 0,
                timeout=max(0.0, deadline_monotonic - time.monotonic()),
            )

    def _accept(self) -> None:
        while not self._closed.is_set():
            try:
                connection, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._calls:
                if self._closed.is_set():
                    connection.close()
                    return
                self._active_calls += 1
                self._connections.add(connection)
                try:
                    threading.Thread(target=self._serve_and_finish, args=(connection,), daemon=True).start()
                except RuntimeError:
                    self._active_calls -= 1
                    self._connections.discard(connection)
                    self._calls.notify_all()
                    connection.close()

    def _serve_and_finish(self, connection: socket.socket) -> None:
        try:
            with connection:
                self._serve(connection)
        finally:
            with self._calls:
                self._active_calls -= 1
                self._connections.discard(connection)
                self._calls.notify_all()

    def _serve(self, connection: socket.socket) -> None:
        import json

        from codex_plugin_scanner.guard.library_calls import run_library_call

        with connection, connection.makefile("rb") as reader:
            try:
                header = json.loads(reader.readline())
            except ValueError:
                return
            if not isinstance(header, dict) or not hmac.compare_digest(str(header.get("nonce")), self.nonce):
                return
            guard_home = Path(str(header.get("guard_home")))

            def answer(request: bytes) -> bytes:
                result = run_library_call(guard_home, request)
                return json.dumps(result, separators=(",", ":"), default=str).encode("utf-8")

            if header.get("mode") == "library-serve":
                from codex_plugin_scanner.guard.cli.desktop_library_call import serve_lines

                def read_request() -> bytes:
                    if self._closed.is_set():
                        return b""
                    request = reader.readline()
                    return b"" if self._closed.is_set() else request

                serve_lines(guard_home, read_request, connection.sendall)
                return
            request = reader.read()
            if request and not self._closed.is_set():
                connection.sendall(answer(request))
            connection.shutdown(socket.SHUT_WR)
        from codex_plugin_scanner.guard.routes.request_host import wait_for_background_work

        wait_for_background_work(shared_process=True)


# What the daemon's hook reviews change: the worker that reviews them, and the
# writer their native receipts go to.
_RESIDENT_ATTRIBUTES = frozenset({"hook_worker", "runtime_hook_evidence_writer"})


class _NativeServerView:
    """Server attributes tests read or seed, from the native daemon.

    Anything beyond ``store`` and ``auth_token`` comes from the request host
    the daemon's library calls build, so state it keeps on disk, such as the
    connect flows, is shared with the calls the daemon makes. The hook worker
    and the evidence its reviews write come from the resident's own host once
    the daemon runs, so a test reads the worker that reviewed the daemon's
    hooks; everything else stays on one host across ``start``, so state a test
    seeds before the daemon runs is the state it reads back afterwards.
    """

    def __init__(self, daemon: Any) -> None:
        object.__setattr__(self, "_daemon", daemon)
        object.__setattr__(self, "store", daemon.store)
        object.__setattr__(self, "_host", None)

    @property
    def auth_token(self) -> str:
        return str(self._daemon.auth_token)

    def _resident_host(self) -> Any | None:
        """The host the daemon's hook library calls review in, once the daemon runs.

        The daemon's hook route hands ``hook.warm``, ``hook.review`` and the rest
        to the resident library, which here runs in this process and keeps one
        host per Guard home. A test that reads the hook worker, its route metrics
        or a tap on its reviews has to read that host, not a second one that
        never sees a hook.
        """

        if not int(getattr(self._daemon, "pid", 0) or 0):
            return None
        from codex_plugin_scanner.guard.routes import hook_calls

        wanted = os.path.realpath(self.store.guard_home)
        with hook_calls._SERVERS_LOCK:
            for key, server in hook_calls._SERVERS.items():
                if os.path.realpath(key) == wanted:
                    return server
        home_dir = Path(self._daemon.home_dir) if self._daemon.home_dir is not None else Path.home()
        # The same arguments the daemon's own ``hook.warm`` sends, so whichever
        # call builds the host first, the other reuses it.
        return hook_calls._server(
            self.store,
            {"port": int(self._daemon.port), "daemon_pid": int(self._daemon.pid), "home_dir": str(home_dir)},
        )

    def _request_host(self) -> Any:
        host = self.__dict__["_host"]
        if host is None:
            from codex_plugin_scanner.guard.routes.request_host import _replay_server_class

            home_dir = Path(self._daemon.home_dir) if self._daemon.home_dir is not None else Path.home()
            # Tests may seed state before the daemon starts and publishes its
            # credential; the host only needs it to answer requests.
            try:
                auth = self.auth_token
            except RuntimeError:
                auth = ""
            host = _replay_server_class()(self.store, int(self._daemon.port), "127.0.0.1", home_dir, auth)
            object.__setattr__(self, "_host", host)
        return host

    def _take_request_host(self) -> Any | None:
        host = self.__dict__["_host"]
        object.__setattr__(self, "_host", None)
        return host

    def _host_for(self, name: str) -> Any:
        if name in _RESIDENT_ATTRIBUTES and (resident := self._resident_host()) is not None:
            return resident
        return self._request_host()

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        return getattr(self._host_for(name), name)

    def __setattr__(self, name: str, value: object) -> None:
        setattr(self._host_for(name), name, value)


class GuardDaemonServer:
    """The native daemon process on ``host:port`` (0 picks a free port)."""

    def __init__(
        self,
        store: GuardStore,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        home_dir: Path | None = None,
        environment: dict[str, str] | None = None,
        **_retired: object,
    ) -> None:
        from ci.native_daemon_harness import NativeGuardDaemon

        self.store = store
        self._library = _LibraryCallServer()
        # ``environment`` is added to the daemon process's own, for example a fixture provider origin.
        self._daemon = NativeGuardDaemon(
            store,
            host,
            port,
            home_dir=home_dir,
            environment=environment,
            cli_command=self._library.cli_command(),
        )
        self.port = port
        self._server = _NativeServerView(self._daemon)
        self._hosts_retired = False
        self._pending_host_retirement: list[Any] = []
        self.unfinished_stop_steps: tuple[str, ...] = ()

    @property
    def auth_token(self) -> str:
        return str(self._daemon.auth_token)

    def start(self) -> None:
        self._hosts_retired = False
        self._daemon.start()
        self.port = self._daemon.port

    def wait_for_hook_worker(self, timeout_seconds: float = 60.0) -> bool:
        """Wait for the daemon's start-time hook warm-up; see ``NativeGuardDaemon``."""

        return self._daemon.wait_for_hook_worker(timeout_seconds)

    def stop(self) -> None:
        self._hosts_retired = False
        self.unfinished_stop_steps = ()
        self._daemon.stop()
        deadline = time.monotonic() + _HOST_RETIRE_SECONDS
        if not self._library.close(deadline_monotonic=deadline):
            self.unfinished_stop_steps = ("library-calls",)
            return
        unfinished: list[str] = []
        extra_hosts = list(getattr(self, "_pending_host_retirement", ()))
        if (view := getattr(self, "_server", None)) is not None and (
            request_host := view._take_request_host()
        ) is not None:
            extra_hosts.append(request_host)
        self._pending_host_retirement = _retire_resident_hosts(self.store.guard_home, extra_hosts, deadline, unfinished)
        packs_released = _retire_extension_control_hosts(self.store.guard_home, deadline)
        if not packs_released:
            unfinished.append("command-packs")
        self.unfinished_stop_steps = tuple(unfinished)
        self._hosts_retired = packs_released and not self._pending_host_retirement

    def retire_unfinished(self) -> None:
        """Ask once more for what the last ``stop`` left running.

        A worker gives its own evidence drain one second of the five this stop
        has. A busy machine can need longer, and only another request finds out
        that the drain ended. ``_finish_service`` still decides.
        """
        if not self._finish_service():
            self.stop()

    def hook_capacity(self) -> dict[str, Any]:
        """The daemon's hook scheduler counters, as its health details report them."""

        import json
        import urllib.request

        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/healthz/details",
            headers={"X-Guard-Token": self.auth_token},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            details = json.loads(response.read().decode("utf-8"))
        capacity = details.get("hook_capacity") if isinstance(details, dict) else None
        return capacity if isinstance(capacity, dict) else {}

    @property
    def requested_stop_completed(self) -> bool:
        """Whether the daemon completed its prescribed stop, not forced cleanup."""
        return self._daemon.requested_stop_completed

    @property
    def native_pid(self) -> int:
        return self._daemon.pid

    def _finish_service(self) -> bool:
        return self._daemon._process is None and getattr(self, "_hosts_retired", False) is True

    def _is_quarantined(self) -> bool:
        return False


_HOST_RETIRE_SECONDS = 5.0


def _retire_resident_hosts(
    guard_home: Path, extra_hosts: list[Any], deadline: float, unfinished: list[str]
) -> list[Any]:
    """Stop all daemon-owned hosts, including the view's private request host.

    In production the library host is its own process and ends with the
    daemon. Here it lives in the test process, so its policy publisher and
    evidence threads would outlive ``stop`` and keep calling the resident,
    restarting it while cleanup tries to stop it. Keep hosts whose threads
    failed to stop so a subsequent cleanup must verify them again, and add the
    fixed name of each step that did not end to ``unfinished``.
    """

    from codex_plugin_scanner.guard.routes import hook_calls

    wanted = os.path.realpath(guard_home)
    with hook_calls._SERVERS_LOCK:
        keys = [key for key in hook_calls._SERVERS if os.path.realpath(key) == wanted]
        servers = [hook_calls._SERVERS.pop(key) for key in keys]
    pending = []
    for server in {id(host): host for host in (*servers, *extra_hosts)}.values():
        left_running: list[str] = []
        step = "hook-worker"
        try:
            state = server.__dict__
            worker = state.get("hook_worker")
            if worker is not None and worker.close(deadline_monotonic=deadline) is False:
                draining = getattr(worker, "_direct_evidence_drain", None) is not None
                left_running.append("evidence-drain" if draining else step)
            step = "evidence-writer"
            stop_writer = getattr(state.get("runtime_hook_evidence_writer"), "stop", None)
            if callable(stop_writer) and stop_writer(timeout_seconds=max(0.0, deadline - time.monotonic())) is False:
                left_running.append(step)
            step = "request-host"
            if server.server_close(timeout_seconds=max(0.0, deadline - time.monotonic())) is False:
                left_running.append(step)
        except Exception:
            # Keep ownership when a worker cannot prove it stopped.
            left_running.append(step)
        if left_running:
            pending.append(server)
            unfinished.extend(left_running)
    return pending


def _retire_extension_control_hosts(guard_home: Path, deadline: float) -> bool:
    """Drop the extension-control service this process kept for ``guard_home``.

    A preview pins the pack cache with an open lease file until its service
    goes away. In production that is when the library process ends with the
    daemon; Windows cannot delete a Guard home while the lease is open. A
    service still busy with a request keeps its leases and its place here, so
    the next ``stop`` tries again. Returns whether every service let go.
    """

    from codex_plugin_scanner.guard import extension_control_host
    from codex_plugin_scanner.guard.extension_controls.extension_control_prepared import release_all_leases

    def left() -> float:
        return max(0.0, deadline - time.monotonic())

    wanted = os.path.realpath(guard_home)
    # The lock is held while another home's service starts, which can outlast this stop.
    lock = extension_control_host._HOSTS_LOCK
    if not lock.acquire(timeout=left()):
        return False
    try:
        hosts = {key: host for key, host in extension_control_host._HOSTS.items() if os.path.realpath(key) == wanted}
    finally:
        lock.release()
    released = True
    for key, host in hosts.items():
        if release_all_leases(host.api, timeout=left()) is False or not lock.acquire(timeout=left()):
            released = False
            continue
        try:
            extension_control_host._HOSTS.pop(key, None)
        finally:
            lock.release()
    return released


__all__ = ["GuardDaemonServer"]
