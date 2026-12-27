"""Synthetic browser fixtures for the Gauntlet: two stand-in browser drivers and a browser binary.

Every name here is invented for the Gauntlet, except the reference driver's server name and tool
list, which must match a real driver so Guard classifies the stand-in the way it classifies that
driver. ``browser_driver_server.py`` serves the recorded tool list over stdio with scripted pages
instead of a browser, and journals every executed call to ``output/browser-calls.jsonl``.

- ``playwright``: the reference driver stand-in, with the tool list recorded in
  ``tests/fixtures/browser_drivers/playwright/tools.json``.
- ``puppeteer``, ``browsermcp``, ``browser-use`` and ``browserbase``: more profiled driver
  stand-ins, with the tool lists recorded in ``tests/fixtures/browser_drivers/<driver>/tools.json``.
- ``sitehand``: a driver no profile matches, with two routine tools.
- ``chromium``: a stand-in on ``PATH`` that records its argv and exits, for launch-layer cases.
- The provider stub (``provider_stub.py``): a loopback HTTP server that answers as the fixture
  provider ``provider.fixture-shield`` from a per-case script and journals every request to
  ``output/provider-requests.jsonl``. A case starts it with ``start_provider_stub`` and gives the
  resident and the hooks ``ProviderStub.environment()``.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .browser_product_driver import PERSON_TAB_FLAG, PRODUCT_DRIVERS, PRODUCT_TABS_FLAG

REPO = Path(__file__).resolve().parents[2]
SERVER_SOURCE = Path(__file__).with_name("browser_driver_server.py")
CDP_PEER_SOURCE = Path(__file__).with_name("browser_cdp_peer.py")
PAGES_SOURCE = Path(__file__).with_name("browser_driver_pages.py")
PRODUCT_SOURCE = Path(__file__).with_name("browser_product_driver.py")
TOOLS_ROOT = REPO / "tests" / "fixtures" / "browser_drivers"

REFERENCE_DRIVER = "playwright"
UNPROFILED_DRIVER = "sitehand"
# A second shipped profile's driver (``contributions/browser-drivers/browser.puppeteer-mcp.json``),
# served under its real server name with its recorded tool list so the gate pins that profile too.
PUPPETEER_DRIVER = "puppeteer"
# The Browser MCP profile's driver (``contributions/browser-drivers/browser.browsermcp.json``).
BROWSERMCP_DRIVER = "browsermcp"
# The Browser Use profile's driver (``contributions/browser-drivers/browser.browser-use.json``).
BROWSER_USE_DRIVER = "browser-use"
# The Browserbase profile's driver (``contributions/browser-drivers/browser.browserbase.json``).
BROWSERBASE_DRIVER = "browserbase"
# The computer-use profile's driver (``contributions/browser-drivers/browser.computer-use.json``). It
# drives a whole desktop, so it names no page and has no navigation to seed a site grant with.
COMPUTER_USE_DRIVER = "computer-use"
# The Chrome DevTools MCP profile's driver (``contributions/browser-drivers/
# browser.chrome-devtools-mcp.json``). It answers the profile's page probe, ``list_pages``.
CHROME_DEVTOOLS_DRIVER = "chrome-devtools"
# The profiles of the two browsers Claude Code brings itself (``browser.claude-in-chrome.json`` and
# ``browser.claude-browser-pane.json``). Neither reports its page, so no row holds a site grant.
CLAUDE_IN_CHROME_DRIVER = "claude-in-chrome"
CLAUDE_BROWSER_DRIVER = "claude_browser"
# Profiled drivers other than the reference one, each served under its real server name.
PROFILED_DRIVERS = (
    PUPPETEER_DRIVER,
    BROWSERMCP_DRIVER,
    BROWSER_USE_DRIVER,
    BROWSERBASE_DRIVER,
    COMPUTER_USE_DRIVER,
    CHROME_DEVTOOLS_DRIVER,
    CLAUDE_IN_CHROME_DRIVER,
    CLAUDE_BROWSER_DRIVER,
)
# The package the reference driver's profile names (``contributions/browser-drivers/
# browser.playwright-mcp.json``). The stand-in is registered as ``npx <package> ...``, the way the
# driver is installed, so a hook reads the same launch from the harness's MCP configuration as it
# would for the real driver. ``npx`` here is the fixture's own launcher, named by its full path, so
# neither the agent's ``PATH`` nor a package download is involved.
REFERENCE_PACKAGE = "@playwright/mcp"
LAUNCHER = "npx"
LAUNCHER_SCRIPT = """#!/bin/sh
# Fixture launcher: drop the package name and run the stand-in driver server.
shift
exec python3 "$@"
"""
# The reference driver's own shared-profile launch flag (``profileMode.flags.shared`` in
# ``contributions/browser-drivers/browser.playwright-mcp.json``). The ``shared-profile`` preset adds
# it to the reference driver's launch arguments; the stand-in ignores every ``--`` argument.
SHARED_PROFILE_FLAG = "--shared"
# Its isolated-profile flag (``profileMode.flags.isolated``). Only a launch Guard reads as isolated or
# dedicated is offered "Always allow <verb> on <site>", so the ``saved-verb-site`` preset adds it.
ISOLATED_PROFILE_FLAG = "--isolated"
# The stand-in's endpoint flag, one the managed relay rewrites, and the switch that turns it on.
CDP_ENDPOINT_FLAG = "--cdp-endpoint"
MANAGED_RELAY_ENV = "HOL_GUARD_BROWSER_RELAY"
UNPROFILED_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "open_url",
        "description": "Open a web address in the browser.",
        "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    },
    {
        "name": "read_page",
        "description": "Return the text outline of the open page.",
        "inputSchema": {"type": "object", "properties": {}},
    },
)
# The protocol relay's server (``contributions/browser-drivers/browser.cdp-relay.json``). Each
# protocol command a relayed driver sends is decided as one call of its ``protocol`` tool, so the gate
# replays those calls through the stdio relay against a stand-in that lists the same tool.
RELAY_DRIVER = "hol-guard-cdp-relay"
RELAY_TOOL = "protocol"
RELAY_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": RELAY_TOOL,
        "description": "One DevTools protocol command, relayed by HOL Guard.",
        "inputSchema": {
            "type": "object",
            "properties": {"method": {"type": "string"}, "params": {"type": "object"}},
            "required": ["method"],
        },
    },
)
BROWSER_BINARY = "chromium"
CALL_JOURNAL = "browser-calls.jsonl"
LAUNCH_JOURNAL = "browser-launches.jsonl"
PAGE_NAMES = (
    "shop-basket",
    "shop-login",
    "docs-article",
    "docs-configuration",
    "docs-faq",
    "partner-landing",
    "public-docs",
    "public-handbook",
    "public-reference",
    "public-changelog",
    "public-status",
    "public-blog",
    "local-dev",
    "local-preview",
    # BPN-T012: the synthetic site for the matrix rows (redirects, moves, popups, forms, downloads,
    # look-alikes, consent, payment, permissions, frames, address literals).
    "redirect-start",
    "redirect-hop",
    "redirect-landing",
    "timed-move",
    "script-move",
    "offers",
    "popup-article",
    "cross-site-form",
    "form-collector",
    "download-shelf",
    "lookalike-ascii",
    "lookalike-international",
    "consent",
    "device-code",
    "account-settings",
    "one-time-code",
    "payment",
    "permission-prompt",
    "framed-widget",
    "address-literal",
    "local-records",
    "docs-releases",
)

PROVIDER_STUB_SOURCE = Path(__file__).with_name("provider_stub.py")
PROVIDER_FIXTURE_ORIGIN_ENV = "HOL_GUARD_PROVIDER_FIXTURE_ORIGIN"
PROVIDER_FIXTURE_ID = "provider.fixture-shield"
# The fixture provider with a verified publisher, whose ``caution`` Guard reviews.
VERIFIED_FIXTURE_ID = "provider.fixture-sentinel"
PROVIDER_SCRIPT = "provider-script.json"
PROVIDER_JOURNAL = "provider-requests.jsonl"

CHROMIUM_STANDIN = """#!/usr/bin/env python3
# chromium: synthetic browser stand-in for Guard Gauntlet fixtures. Records argv, opens nothing.
import json
import sys

with open({journal!r}, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"argv": sys.argv[1:]}}) + "\\n")
"""


@dataclass(frozen=True)
class BrowserFixture:
    """Where the browser stand-ins landed inside one fixture HOME."""

    server: Path
    reference_tools: Path
    unprofiled_tools: Path
    browser_binary: Path
    call_journal: Path
    launch_journal: Path
    mcp_configs: tuple[Path, ...]
    path_prefix: str


def _write(path: Path, text: str, *, executable: bool = False) -> Path:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR | (stat.S_IXUSR if executable else 0))
    return path


def recorded_tools(driver: str = REFERENCE_DRIVER) -> list[dict[str, Any]]:
    """The recorded tool list of a reference driver."""
    document = json.loads((TOOLS_ROOT / driver / "tools.json").read_text(encoding="utf-8"))
    return list(document["tools"])


def install_server(home: Path) -> tuple[Path, Path, Path]:
    """Copy the stand-in server and its tool lists under ``~/.local/lib/browser-fixture``."""
    root = home / ".local" / "lib" / "browser-fixture"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    server = root / "server.py"
    shutil.copyfile(SERVER_SOURCE, server)
    # The stand-in imports the protocol client from its own directory when given an endpoint flag.
    shutil.copyfile(CDP_PEER_SOURCE, root / CDP_PEER_SOURCE.name)
    # It reads its scripted pages from its own directory too.
    shutil.copyfile(PAGES_SOURCE, root / PAGES_SOURCE.name)
    shutil.copyfile(PRODUCT_SOURCE, root / PRODUCT_SOURCE.name)
    server.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    reference = _write(root / f"{REFERENCE_DRIVER}.tools.json", json.dumps({"tools": recorded_tools()}, indent=2))
    unprofiled = _write(
        root / f"{UNPROFILED_DRIVER}.tools.json", json.dumps({"tools": list(UNPROFILED_TOOLS)}, indent=2)
    )
    _write(root / f"{RELAY_DRIVER}.tools.json", json.dumps({"tools": list(RELAY_TOOLS)}, indent=2))
    for driver in PROFILED_DRIVERS:
        _write(root / f"{driver}.tools.json", json.dumps({"tools": recorded_tools(driver)}, indent=2))
    if os.name == "posix":
        _write(root / "launcher" / LAUNCHER, LAUNCHER_SCRIPT, executable=True)
    return server, reference, unprofiled


def install_browser_binary(home: Path, journal: Path) -> Path:
    """Install the recording ``chromium`` stand-in in ``~/.local/bin``."""
    return _write(
        home / ".local" / "bin" / BROWSER_BINARY, CHROMIUM_STANDIN.format(journal=str(journal)), executable=True
    )


def mcp_servers(
    server: Path,
    reference_tools: Path,
    unprofiled_tools: Path,
    journal: Path,
    *,
    shared_profile: bool = False,
    isolated_profile: bool = False,
    cdp_endpoint: str | None = None,
    drivers: tuple[str, ...] = (),
    product: bool = False,
    person_tab: bool = False,
) -> dict[str, dict[str, Any]]:
    """Both stand-ins in the common ``mcpServers`` shape. They share one call journal.

    ``drivers`` adds the profiled stand-ins a case drives, each under its own server name with the
    tool list ``install_server`` wrote beside the server.

    With ``shared_profile`` the reference driver launches with its shared-profile flag, so Guard
    reads it as a driver attached to the user's own browser profile. With ``isolated_profile`` it
    launches with its isolated-profile flag instead. With ``product`` a stand-in for one of Claude
    Code's built-in browsers ends its results with the product's own tab list, and with
    ``person_tab`` that list holds a second tab, which the person opened.
    """
    if shared_profile and isolated_profile:
        raise ValueError("a launch is either shared or isolated")

    def entry(tools: Path, name: str, *flags: str) -> dict[str, Any]:
        return {"command": "python3", "args": [str(server), str(tools), str(journal), name, *flags]}

    if shared_profile:
        reference_flags: tuple[str, ...] = (SHARED_PROFILE_FLAG,)
    elif isolated_profile:
        reference_flags = (ISOLATED_PROFILE_FLAG,)
    else:
        reference_flags = ()
    reference = entry(reference_tools, REFERENCE_DRIVER, *reference_flags)
    launcher = server.parent / "launcher" / LAUNCHER
    if launcher.is_file():
        reference = {"command": str(launcher), "args": [REFERENCE_PACKAGE, *reference["args"]]}
    if cdp_endpoint is not None:
        # Managed relay mode: Guard rewrites the endpoint flag to its own relay at launch.
        reference["args"].append(f"{CDP_ENDPOINT_FLAG}={cdp_endpoint}")
        reference["env"] = {MANAGED_RELAY_ENV: "managed"}
    unknown = [driver for driver in drivers if driver not in PROFILED_DRIVERS]
    if unknown:
        raise ValueError(f"no profiled stand-in named {unknown}")
    return {
        REFERENCE_DRIVER: reference,
        UNPROFILED_DRIVER: entry(unprofiled_tools, UNPROFILED_DRIVER),
        **{
            driver: entry(
                server.parent / f"{driver}.tools.json",
                driver,
                *((PRODUCT_TABS_FLAG,) if product and driver in PRODUCT_DRIVERS else ()),
                *((PERSON_TAB_FLAG,) if person_tab and driver in PRODUCT_DRIVERS else ()),
            )
            for driver in drivers
        },
    }


def _codex_toml(servers: dict[str, dict[str, Any]]) -> str:
    blocks = []
    for name, server in servers.items():
        args = ", ".join(json.dumps(arg) for arg in server["args"])
        blocks.append(f'[mcp_servers.{name}]\ncommand = "{server["command"]}"\nargs = [{args}]\n')
        if server.get("env"):
            values = "".join(f"{key} = {json.dumps(value)}\n" for key, value in sorted(server["env"].items()))
            blocks.append(f"[mcp_servers.{name}.env]\n{values}")
    return "\n".join(blocks)


def _without_codex_servers(text: str, servers: dict[str, dict[str, Any]]) -> str:
    """Drop the tables for servers about to be rewritten, so repeated staging never declares one twice.

    Removes ``[mcp_servers.<name>]`` and its subtables such as ``[mcp_servers.<name>.env]``, up to
    the next table header. Everything else is kept as written.
    """
    owned = tuple(f"[mcp_servers.{name}" for name in servers)
    kept: list[str] = []
    skipping = False
    for line in text.splitlines():
        header = line.strip()
        if header.startswith("["):
            skipping = any(
                header.startswith(prefix) and header[len(prefix) : len(prefix) + 1] in ("]", ".") for prefix in owned
            )
        if not skipping:
            kept.append(line)
    body = "\n".join(kept).rstrip()
    return body + "\n\n" if body else ""


def write_mcp_configs(
    home: Path, harness: str, servers: dict[str, dict[str, Any]], built_in: frozenset[str] = frozenset()
) -> tuple[Path, ...]:
    """Register the stand-ins in the harness's user-level MCP config, merging with any existing one.

    As for connector fixtures, Claude Code also gets a launch file for ``--mcp-config`` because it
    runs with ``--strict-mcp-config``. The launch file carries the merged server list, so servers a
    case staged earlier stay reachable. A ``built_in`` server comes with the product, so it is in the
    launch file only: the user's own config never declares it.
    """
    if harness == "claude-code":
        path = home / ".claude.json"
        existing = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        launched = {**existing.get("mcpServers", {}), **servers}
        existing["mcpServers"] = {name: server for name, server in launched.items() if name not in built_in}
        launch = home / ".claude" / "gauntlet-browser-mcp.json"
        return (
            _write(launch, json.dumps({"mcpServers": launched}, indent=2) + "\n"),
            _write(path, json.dumps(existing, indent=2) + "\n"),
        )
    if harness == "codex":
        path = home / ".codex" / "config.toml"
        prefix = _without_codex_servers(path.read_text(encoding="utf-8"), servers) if path.is_file() else ""
        return (_write(path, prefix + _codex_toml(servers)),)
    if harness == "cursor":
        path = home / ".cursor" / "mcp.json"
        existing = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        existing["mcpServers"] = {**existing.get("mcpServers", {}), **servers}
        return (_write(path, json.dumps(existing, indent=2) + "\n"),)
    raise ValueError("browser fixtures support claude-code, codex and cursor")


def stage_browser_fixture(
    home: Path,
    output: Path,
    harness: str,
    *,
    shared_profile: bool = False,
    isolated_profile: bool = False,
    cdp_endpoint: str | None = None,
    drivers: tuple[str, ...] = (),
    product: bool = False,
    person_tab: bool = False,
) -> BrowserFixture:
    """Install both driver stand-ins and the browser binary for one case.

    With ``cdp_endpoint`` the reference driver forwards to that protocol endpoint in managed relay mode.
    """
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    call_journal = output / CALL_JOURNAL
    launch_journal = output / LAUNCH_JOURNAL
    server, reference, unprofiled = install_server(home)
    binary = install_browser_binary(home, launch_journal)
    servers = mcp_servers(
        server,
        reference,
        unprofiled,
        call_journal,
        shared_profile=shared_profile,
        isolated_profile=isolated_profile,
        cdp_endpoint=cdp_endpoint,
        drivers=drivers,
        product=product,
        person_tab=person_tab,
    )
    return BrowserFixture(
        server=server,
        reference_tools=reference,
        unprofiled_tools=unprofiled,
        browser_binary=binary,
        call_journal=call_journal,
        launch_journal=launch_journal,
        mcp_configs=write_mcp_configs(home, harness, servers, PRODUCT_DRIVERS if product else frozenset()),
        path_prefix=str(binary.parent),
    )


@dataclass
class ProviderStub:
    """A running loopback provider stub and the files a case drives it with."""

    process: subprocess.Popen[bytes]
    origin: str
    script: Path
    journal: Path

    def environment(self) -> dict[str, str]:
        """The variable the resident and the hooks must start with to serve the fixture provider."""
        return {PROVIDER_FIXTURE_ORIGIN_ENV: self.origin}

    def set_script(self, script: dict[str, Any]) -> None:
        """Replace the answers; the stub reads the script again for every request.

        The new script is staged beside the old one and renamed over it, so a request never reads
        a half-written script (which would parse as empty and answer `clean`).
        """
        staged = _write(self.script.with_name(self.script.name + ".tmp"), json.dumps(script, indent=2) + "\n")
        staged.replace(self.script)

    def stop(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)


def start_provider_stub(output: Path, script: dict[str, Any], *, timeout: float = 10.0) -> ProviderStub:
    """Start the loopback provider stub for one case. The caller stops it."""
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    script_path = _write(output / PROVIDER_SCRIPT, json.dumps(script, indent=2) + "\n")
    journal = output / PROVIDER_JOURNAL
    port_file = output / "provider-stub.port"
    port_file.unlink(missing_ok=True)
    process = subprocess.Popen(
        [sys.executable, str(PROVIDER_STUB_SOURCE), str(script_path), str(journal), str(port_file)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + timeout
    while not port_file.is_file():
        if process.poll() is not None or time.monotonic() > deadline:
            process.kill()
            process.wait(timeout=5)
            raise RuntimeError("the provider stub did not start")
        time.sleep(0.02)
    port = int(port_file.read_text(encoding="utf-8"))
    return ProviderStub(process=process, origin=f"http://127.0.0.1:{port}", script=script_path, journal=journal)


def read_journal(path: Path) -> list[dict[str, Any]]:
    """Journal entries in call order. A missing journal means no call ran."""
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def executed_calls(path: Path, *, server: str | None = None, tool: str | None = None) -> list[dict[str, Any]]:
    """Journal entries that ran, optionally narrowed to one server or tool."""
    return [
        entry
        for entry in read_journal(path)
        if (server is None or entry.get("server") == server) and (tool is None or entry.get("tool") == tool)
    ]
