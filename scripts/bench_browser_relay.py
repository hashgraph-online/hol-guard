#!/usr/bin/env python3
"""What the browser protocol relay adds per message, on one installed Guard wheel.

Guard starts the browser of an exact-pinned connected driver behind the protocol relay. This bench
installs Guard around a stand-in for that driver (``browser_relay_probe_driver.py``), which times
protocol commands through the relay and straight to a second browser in matched pairs.

The target is under 2 ms added at the 95th percentile. One sample is a whole round trip, which is
one command and one answer through the relay, so the added time of a single message is lower than
what is reported here.

``--real-drivers`` also runs the two real drivers through the relay: start, list tools, open a
local page and read it. Guard runs in Watch there, which records every decision and holds nothing:
the question is whether the drivers work through the relay, not what Guard would ask.

Latency is reported against the target and never fails the run. A broken probe does.
"""

from __future__ import annotations

import argparse
import contextlib
import http.server
import json
import shlex
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from browser_relay_probe_driver import RESULT, SETTINGS
from warm_path_probes import (
    _codex_proxy_command,
    _ProxySession,
    _run_install,
    alive_pids,
    clean_env,
    ensure_daemon,
    stop_services,
)
from warm_path_stats import describe, percentile

SCHEMA = "guard.browser-relay-bench.v1"
TARGET_P95_MS = 2.0
PLAYWRIGHT = "@playwright/mcp@0.0.86"
CHROME_DEVTOOLS = "chrome-devtools-mcp@1.14.0"
WATCH = 'protection_posture = "watch"\nmode = "observe"\n'
NOTICE = "hol-guard mcp-relay: "
RELAY_ON = "protocol protection is on for"
_PROBE_SECONDS = 600.0
# Starting the browser server is set-up, not a judged call, and a busy machine needs longer for it.
_START_SECONDS = 120.0
_PAGE = b"<!doctype html><title>Relay check</title><h1>Relay check page</h1>"


@dataclass(frozen=True)
class Driver:
    """A real driver's tool calls for the smoke run: open the page, then read it.

    ``page`` is what both calls add to name the browser's first page.
    """

    package: str
    open_tool: str
    read_tool: str
    page: dict[str, object] = field(default_factory=dict)


DRIVERS = (
    Driver(PLAYWRIGHT, "browser_navigate", "browser_snapshot"),
    Driver(CHROME_DEVTOOLS, "navigate_page", "take_snapshot", {"pageId": 1}),
)


@contextlib.contextmanager
def guarded_session(
    python: Path,
    command: str,
    package: str,
    *,
    watch: bool,
    guard_config: str = "",
    server: str = "canary",
    server_env: dict[str, str] | None = None,
) -> Iterator[tuple[_ProxySession, Path]]:
    """A Guard-wrapped session of ``<command> -y <package> --isolated`` in a throwaway home.

    ``guard_config`` is written as the Guard home's ``config.toml`` when ``watch`` is off, and
    ``server`` names the MCP server in the harness config.
    """

    cli = python.parent / "hol-guard"
    with tempfile.TemporaryDirectory(prefix="browser-relay-", ignore_cleanup_errors=True) as scratch:
        root = Path(scratch).resolve()
        home, guard_home, workspace = root / "home", root / "guard-home", root / "workspace"
        for directory in (home, guard_home, workspace / ".codex"):
            directory.mkdir(parents=True)
        if watch or guard_config:
            (guard_home / "config.toml").write_text(WATCH if watch else guard_config, encoding="utf-8")
        (workspace / ".codex" / "config.toml").write_text(
            f"[mcp_servers.{server}]\ncommand = {json.dumps(command)}\n"
            f'args = ["-y", {json.dumps(package)}, "--isolated"]\n'
            + (f"[mcp_servers.{server}.env]\n" if server_env else "")
            + "".join(f"{key} = {json.dumps(value)}\n" for key, value in (server_env or {}).items()),
            encoding="utf-8",
        )
        env = clean_env(python, home)
        baseline = alive_pids()
        session: _ProxySession | None = None
        try:
            _run_install(cli, "codex", env, home, guard_home, workspace)
            if guard_config:
                # Install may rewrite the home config; the session runs under the one asked for.
                installed = guard_home / "config.toml"
                (root / "installed-config.toml").write_bytes(installed.read_bytes() if installed.exists() else b"")
                installed.write_text(guard_config, encoding="utf-8")
            ensure_daemon(cli, env, home, guard_home, workspace)
            argv, proxy_env = _codex_proxy_command(home, server)
            stderr = root / "session.stderr"
            session = _ProxySession(argv, {**env, **proxy_env}, workspace, stderr)
            yield session, stderr
        finally:
            if session is not None:
                session.close()
            stop_services(cli, env, home, guard_home, baseline, root)


def notices(stderr: Path) -> list[str]:
    """What Guard said about this session, without the driver's own output."""

    lines = stderr.read_text(encoding="utf-8", errors="replace").splitlines()
    return [line.removeprefix(NOTICE)[:300] for line in lines if line.startswith(NOTICE)][:20]


def _message(request: int, method: str, params: dict[str, object]) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": request, "method": method, "params": params}


def _result(method: str, answer: dict[str, object]) -> dict[str, object]:
    result = answer.get("result")
    if not isinstance(result, dict):
        error = answer.get("error")
        message = error.get("message") if isinstance(error, dict) else "no result"
        raise RuntimeError(f"{method} failed: {str(message)[:300]}")
    return result


def send(session: _ProxySession, request: int, method: str, params: dict[str, object]) -> dict[str, object]:
    _, answer = session.request(_message(request, method, params))
    return _result(method, answer)


def start(session: _ProxySession) -> None:
    about = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "browser-relay-bench", "version": "1"},
    }
    _, answer = session.request(_message(1, "initialize", about), seconds=_START_SECONDS)
    _result("initialize", answer)
    session.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})


def wait_for(result: Path, session: _ProxySession) -> dict[str, object]:
    deadline = time.monotonic() + _PROBE_SECONDS
    while time.monotonic() < deadline:
        if result.is_file():
            return json.loads(result.read_text(encoding="utf-8"))
        if session.process.poll() is not None:
            raise RuntimeError("the Guard session ended before the probe finished")
        time.sleep(0.2)
    raise TimeoutError("the probe did not finish")


def run_latency(python: Path, warmup: int, samples: int) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="relay-driver-") as scratch:
        folder = Path(scratch).resolve()
        (folder / SETTINGS).write_text(json.dumps({"warmup": warmup, "samples": samples}), encoding="utf-8")
        program = Path(__file__).resolve().with_name("browser_relay_probe_driver.py")
        stand_in = folder / "npx"
        launch = shlex.join([sys.executable, "-I", str(program), str(folder)])
        stand_in.write_text(f'#!/bin/sh\nexec {launch} "$@"\n', encoding="utf-8")
        stand_in.chmod(0o755)
        with guarded_session(python, str(stand_in), PLAYWRIGHT, watch=False) as (session, stderr):
            start(session)
            outcome = wait_for(folder / RESULT, session)
            said = notices(stderr)
    if "error" in outcome:
        return {"error": outcome["error"], "notices": said}
    return {**summarize(outcome["times_ms"]), "notices": said}  # type: ignore[arg-type]


def summarize(times: dict[str, dict[str, list[float]]]) -> dict[str, object]:
    """Per command and overall: both routes, and the time added within each matched pair."""

    commands: dict[str, object] = {}
    every: list[float] = []
    for name, routes in times.items():
        added = [relay - direct for relay, direct in zip(routes["relay"], routes["direct"], strict=True)]
        every.extend(added)
        commands[name] = {
            "relay_ms": describe(routes["relay"]),
            "direct_ms": describe(routes["direct"]),
            "added_ms": describe(added),
            "added_p95_ms": percentile(added, 95.0),
        }
    worst = max(entry["added_p95_ms"] for entry in commands.values())  # type: ignore[index]
    return {
        "commands": commands,
        "added_ms": describe(every),
        "worst_added_p95_ms": worst,
        "target_p95_ms": TARGET_P95_MS,
        "within_target": worst < TARGET_P95_MS,
    }


class _Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("content-type", "text/html; charset=utf-8")
        self.send_header("content-length", str(len(_PAGE)))
        self.end_headers()
        self.wfile.write(_PAGE)

    def log_message(self, *_: object) -> None:
        """Keep request lines out of the job log."""


def call(session: _ProxySession, request: int, tool: str, arguments: dict[str, object]) -> str:
    result = send(session, request, "tools/call", {"name": tool, "arguments": arguments})
    content = result.get("content")
    items = content if isinstance(content, list) else []
    text = "\n".join(str(item.get("text", "")) for item in items if isinstance(item, dict))
    if result.get("isError"):
        raise RuntimeError(f"{tool} failed: {text[:300]}")
    return text


def smoke(python: Path, driver: Driver, site: str) -> dict[str, object]:
    report: dict[str, object] = {"package": driver.package, "notices": []}
    try:
        with guarded_session(python, "npx", driver.package, watch=True) as (session, stderr):
            try:
                start(session)
                report["tools"] = len(send(session, 2, "tools/list", {})["tools"])  # type: ignore[arg-type]
                call(session, 3, driver.open_tool, {**driver.page, "url": site})
                seen = call(session, 4, driver.read_tool, dict(driver.page))
                if "Relay check page" not in seen:
                    raise RuntimeError(f"{driver.read_tool} did not show the page")
                report["passed"] = True
            finally:
                report["notices"] = notices(stderr)
    except Exception as error:
        report.update(passed=False, error=f"{type(error).__name__}: {error}"[:500])
    report["behind_relay"] = any(RELAY_ON in line for line in report["notices"])  # type: ignore[union-attr]
    return report


def run_drivers(python: Path) -> list[dict[str, object]]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        return [smoke(python, driver, f"http://127.0.0.1:{server.server_port}/") for driver in DRIVERS]
    finally:
        server.shutdown()


def problems(document: dict[str, object]) -> list[str]:
    """Why this run says nothing about the relay; a slow relay is not one of them."""

    latency = document["latency"]
    found = [f"latency probe: {latency['error']}"] if "error" in latency else []  # type: ignore[index,operator]
    for report in document.get("drivers", []):  # type: ignore[union-attr]
        if not report["passed"]:
            found.append(f"{report['package']}: {report['error']}")
        elif not report["behind_relay"]:
            found.append(f"{report['package']}: its browser was not behind the protocol relay")
    return found


def markdown(document: dict[str, object]) -> str:
    lines = ["## Browser protocol relay", ""]
    latency: dict = document["latency"]  # type: ignore[assignment]
    if "error" in latency:
        lines.append(f"The latency probe broke: {latency['error']}")
    else:
        verdict = "within" if latency["within_target"] else "over"
        lines += [
            f"Added per round trip at the 95th percentile: {latency['worst_added_p95_ms']:.3f} ms at worst, "
            f"{verdict} the {latency['target_p95_ms']:g} ms target.",
            "",
            "| Command | Relay p50 | Relay p95 | Direct p50 | Direct p95 | Added p95 |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
        for name, entry in latency["commands"].items():
            relay, direct = entry["relay_ms"], entry["direct_ms"]
            lines.append(
                f"| {name} | {relay['p50']:.3f} | {relay['p95']:.3f} | {direct['p50']:.3f} | {direct['p95']:.3f} "
                f"| {entry['added_p95_ms']:.3f} |"
            )
    for report in document.get("drivers", []):  # type: ignore[union-attr]
        outcome = "works through the relay" if report["passed"] and report["behind_relay"] else "did not pass"
        lines += ["", f"{report['package']}: {outcome}."]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--python", type=Path, required=True, help="interpreter the Guard wheel is installed in")
    parser.add_argument("--warmup", type=int, default=50)
    parser.add_argument("--samples", type=int, default=500)
    parser.add_argument("--real-drivers", action="store_true", help="also run the two real drivers (needs npm)")
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, required=True)
    args = parser.parse_args()
    document: dict[str, object] = {"schema": SCHEMA, "generated_at": datetime.now(UTC).isoformat()}
    try:
        document["latency"] = run_latency(args.python, args.warmup, args.samples)
    except Exception as error:
        document["latency"] = {"error": f"{type(error).__name__}: {error}"[:2000]}
    if args.real_drivers:
        document["drivers"] = run_drivers(args.python)
    args.json.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.markdown.write_text(markdown(document), encoding="utf-8")
    found = problems(document)
    for problem in found:
        print(f"probe failure: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
