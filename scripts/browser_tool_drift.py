#!/usr/bin/env python3
"""Draft one issue listing new upstream tools per first-party browser driver (BP-T174, R-QUIET-5).

``scripts/upstream_drift.py`` reports a first-party profile whose recorded npm release moved. This
check goes one step further: it starts each driver's current release, reads its MCP ``tools/list``,
and compares the tool names with the profile's ``tools``. For every driver with new tools it runs
the released Extension Builder (``hol-guard extensions generate --browser``) on just those tools,
so the issue carries a generated profile patch and the draft gate rows a maintainer reviews.

The check only reads and drafts. It never edits a profile or opens a pull request; the workflow
turns the drafted body into one issue. A new tool stays an unclassified review until a reviewed
profile change lands.

Upstream text never reaches the issue: tool names must be lowercase slugs, descriptions are
dropped, and the generated entries carry only the closed verb and argument pointers.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scripts.upstream_drift import REPOSITORY, browser_driver_pins

SCHEMA = "hol.guard.browser-tool-drift.v1"
ISSUE_TITLE = "Browser driver tool drift"
_TOOL_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_PROTOCOL_VERSION = "2025-06-18"
_LIST_TIMEOUT_SECONDS = 120
_TOOL_LIMIT = 256

ListTools = Callable[[str], list[dict[str, Any]]]
Generate = Callable[[str, str, str, list[dict[str, Any]]], dict[str, Any]]


class DriftError(Exception):
    """A driver's tools could not be listed or drafted."""


@dataclass
class DriverDrift:
    driver_id: str
    package: str
    source: str
    new_tools: list[str] = field(default_factory=list)
    removed_tools: list[str] = field(default_factory=list)
    skipped_tools: int = 0
    patch: str = ""
    gate_rows: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""


def _requests() -> str:
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": _PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "hol-guard-browser-tool-drift", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    return "".join(json.dumps(message) + "\n" for message in messages)


def tools_from_output(stdout: str) -> list[dict[str, Any]]:
    """The tools of the ``tools/list`` answer in a server's stdout."""
    for line in stdout.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(message, dict) and message.get("id") == 2:
            tools = (message.get("result") or {}).get("tools")
            if not isinstance(tools, list):
                raise DriftError("the server answered tools/list without a tool array")
            return [tool for tool in tools[:_TOOL_LIMIT] if isinstance(tool, dict)]
    raise DriftError("the server did not answer tools/list")


def npx_list_tools(package: str) -> list[dict[str, Any]]:
    """Start ``package@latest`` over stdio and read its tool list."""
    try:
        completed = subprocess.run(
            ["npx", "-y", f"{package}@latest"],
            input=_requests(),
            capture_output=True,
            text=True,
            timeout=_LIST_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        # A stdio server keeps running after it answers; the answer is in what it already wrote.
        output = error.stdout.decode() if isinstance(error.stdout, bytes) else (error.stdout or "")
        return tools_from_output(output)
    except OSError as error:
        raise DriftError("npx could not be started") from error
    return tools_from_output(completed.stdout)


def cli_generate(slug: str, server: str, name: str, tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Draft profile entries and gate rows with the released Extension Builder."""
    with tempfile.TemporaryDirectory(prefix="guard-tool-drift-") as scratch:
        root = Path(scratch)
        source = root / "tools.json"
        source.write_text(json.dumps({"tools": tools}), encoding="utf-8")
        output, gate_output = root / "draft.json", root / "draft.gate-rows.json"
        completed = subprocess.run(
            [
                "hol-guard", "extensions", "generate", "--browser", "--from", "mcp",
                "--input", str(source), "--slug", slug, "--server", server, "--name", name,
                "--publisher-name", "HOL Guard", "--output", str(output),
                "--gate-output", str(gate_output), "--json",
            ],
            capture_output=True,
            text=True,
            timeout=_LIST_TIMEOUT_SECONDS,
            check=False,
        )  # fmt: skip
        if completed.returncode != 0 or not output.is_file():
            raise DriftError("the Extension Builder refused the new tools")
        profile = json.loads(output.read_text(encoding="utf-8"))
        rows = json.loads(gate_output.read_text(encoding="utf-8")) if gate_output.is_file() else []
    return {"tools": profile.get("tools", []), "gate_rows": rows if isinstance(rows, list) else []}


def _profile_text(profile: dict[str, Any]) -> str:
    return json.dumps(profile, indent=2, ensure_ascii=False) + "\n"


def drift_for(repository: Path, source: str, package: str, list_tools: ListTools, generate: Generate) -> DriverDrift:
    profile = json.loads((repository / source).read_text(encoding="utf-8"))
    drift = DriverDrift(profile["id"], package, source)
    try:
        upstream = list_tools(package)
    except DriftError as error:
        drift.error = str(error)
        return drift
    listed = {tool.get("name") for tool in profile.get("tools", [])}
    names = [tool.get("name") for tool in upstream]
    valid = {name for name in names if isinstance(name, str) and _TOOL_NAME.fullmatch(name)}
    drift.skipped_tools = len(names) - len(valid)
    drift.new_tools = sorted(valid - listed)
    drift.removed_tools = sorted(name for name in listed if isinstance(name, str) and name not in valid)
    if not drift.new_tools:
        return drift
    slug = profile["id"].removeprefix("browser.")
    server = ((profile.get("match") or {}).get("mcpServerNames") or [slug])[0]
    fresh = [tool for tool in upstream if tool.get("name") in drift.new_tools]
    # The builder refuses a shipped id, so it drafts under a scratch slug that the rows then lose.
    draft_slug = f"drift-{slug}"
    try:
        draft = generate(draft_slug, server, str(profile.get("name", slug)), fresh)
    except DriftError as error:
        drift.error = str(error)
        return drift
    added = [tool for tool in draft["tools"] if tool.get("name") in drift.new_tools]
    patched = {**profile, "tools": [*profile.get("tools", []), *added]}
    drift.patch = "".join(
        difflib.unified_diff(
            _profile_text(profile).splitlines(keepends=True),
            _profile_text(patched).splitlines(keepends=True),
            fromfile=f"a/{source}",
            tofile=f"b/{source}",
        )
    )
    drift.gate_rows = [
        {**row, "id": str(row.get("id", "")).replace(f"browser-{draft_slug}-", f"browser-{slug}-")}
        for row in draft["gate_rows"]
        if isinstance(row, dict) and row.get("tool") in drift.new_tools
    ]
    return drift


def check(repository: Path, list_tools: ListTools, generate: Generate) -> list[DriverDrift]:
    return [
        drift_for(repository, pin.source, pin.project, list_tools, generate)
        for pin in browser_driver_pins(repository)
        if pin.kind == "npm"
    ]


def issue_body(drifts: list[DriverDrift]) -> str | None:
    """The issue body, or None when no driver has new tools."""
    changed = [drift for drift in drifts if drift.new_tools]
    if not changed:
        return None
    lines = [
        f"## {ISSUE_TITLE}",
        "",
        "Current upstream releases list tools these first-party profiles do not. Until a reviewed "
        "profile change maps them, each one is an unclassified review. The patch and gate rows below "
        "are drafts from the Extension Builder: check every verb, add the rows to "
        "`tests/fixtures/benign_false_positive_gate.json`, then set `referenceVersion`.",
        "",
    ]
    for drift in changed:
        lines += [f"### `{drift.driver_id}` (`{drift.package}`)", ""]
        lines.append("New tools: " + ", ".join(f"`{name}`" for name in drift.new_tools))
        if drift.removed_tools:
            lines.append("No longer listed: " + ", ".join(f"`{name}`" for name in drift.removed_tools))
        if drift.error:
            lines.append(f"Draft unavailable: {drift.error}.")
        if drift.patch:
            lines += ["", "<details><summary>Profile patch</summary>", "", "```diff", drift.patch.rstrip(), "```"]
            lines += ["", "</details>"]
        if drift.gate_rows:
            rows = json.dumps(drift.gate_rows, indent=2)
            lines += ["", "<details><summary>Draft gate rows</summary>", "", "```json", rows, "```", "", "</details>"]
        lines.append("")
    unlisted = [drift for drift in drifts if drift.error and not drift.new_tools]
    if unlisted:
        lines.append("Not checked: " + ", ".join(f"`{drift.driver_id}` ({drift.error})" for drift in unlisted))
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repository", type=Path, default=REPOSITORY)
    parser.add_argument("--json", type=Path, help="write the machine-readable report here")
    parser.add_argument("--issue-body", type=Path, help="write the issue body here when a driver has new tools")
    args = parser.parse_args(argv)
    drifts = check(args.repository, npx_list_tools, cli_generate)
    if args.json:
        report = {"schema": SCHEMA, "drivers": [drift.__dict__ for drift in drifts]}
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    body = issue_body(drifts)
    if body is None:
        print("No first-party browser driver lists a tool its profile does not.")
        return 0
    if args.issue_body:
        args.issue_body.write_text(body, encoding="utf-8")
    print(body, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
