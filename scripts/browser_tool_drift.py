#!/usr/bin/env python3
"""Draft one issue listing new upstream tools per first-party browser driver (BP-T174, R-QUIET-5).

``scripts/upstream_drift.py`` reports a first-party profile whose recorded npm release moved. This
check goes one step further: it starts the release each profile was reviewed against and the newest
one, reads their MCP ``tools/list``, and compares the tool names with the profile's ``tools``. For
every driver with new tools it runs the released Extension Builder
(``hol-guard extensions generate --browser``) on just those tools,
so the issue carries a generated profile patch and the draft gate rows a maintainer reviews.

The check only reads and drafts. It never edits a profile or opens a pull request; the workflow
turns the drafted body into one issue. A new tool stays an unclassified review until a reviewed
profile change lands. With ``--fail-on-drift`` the run also exits 1, so a scheduled job turns red.

The job that starts upstream packages only writes the JSON report. A separate job that runs no
upstream code rebuilds the issue body from it with ``--render-report``, checking every field.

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
_PATCH_LIMIT = 65536
# Name likeness from which an old and a new tool with different arguments are called one renamed tool.
_RENAME_LIKENESS = 0.8
_ERROR_TEXT = re.compile(r"^[A-Za-z0-9 .,:;()_/'+=-]{0,500}$")

ListTools = Callable[[str, str], list[dict[str, Any]]]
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
    renamed_tools: list[list[str]] = field(default_factory=list)
    unmapped_pinned_tools: list[str] = field(default_factory=list)
    skipped_tools: int = 0
    patch: str = ""
    gate_rows: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""

    @property
    def has_drift(self) -> bool:
        """The profile misses a tool of the reviewed release, or upstream added, renamed or dropped one."""
        return bool(self.new_tools or self.removed_tools or self.unmapped_pinned_tools or self.skipped_tools)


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
            result = message.get("result")
            tools = result.get("tools") if isinstance(result, dict) else None
            if not isinstance(tools, list):
                raise DriftError("the server answered tools/list without a tool array")
            # A partial listing would hide a new tool and could close the issue, so it is not compared.
            if result.get("nextCursor"):
                raise DriftError("the server pages its tool list, so the listing is incomplete")
            if len(tools) > _TOOL_LIMIT:
                raise DriftError(f"the server lists more than {_TOOL_LIMIT} tools")
            if not all(isinstance(tool, dict) for tool in tools):
                raise DriftError("the server returned invalid tool list entries")
            return tools
    raise DriftError("the server did not answer tools/list")


def npx_list_tools(package: str, version: str) -> list[dict[str, Any]]:
    """Start one release of ``package`` over stdio and read its tool list."""
    try:
        completed = subprocess.run(
            ["npx", "-y", f"{package}@{version}"],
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
        try:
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
        except subprocess.TimeoutExpired as error:
            raise DriftError("the Extension Builder timed out") from error
        except OSError as error:
            raise DriftError("the Extension Builder could not be started") from error
        if completed.returncode != 0 or not output.is_file():
            raise DriftError("the Extension Builder refused the new tools")
        try:
            profile = json.loads(output.read_text(encoding="utf-8"))
            rows = json.loads(gate_output.read_text(encoding="utf-8")) if gate_output.is_file() else []
        except (OSError, ValueError) as error:
            raise DriftError("the Extension Builder wrote an unreadable draft") from error
    tools = profile.get("tools", []) if isinstance(profile, dict) else []
    return {"tools": tools if isinstance(tools, list) else [], "gate_rows": rows if isinstance(rows, list) else []}


def _profile_text(profile: dict[str, Any]) -> str:
    return json.dumps(profile, indent=2, ensure_ascii=False) + "\n"


def _named(tools: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    named: dict[str, dict[str, Any]] = {}
    duplicates: set[str] = set()
    for tool in tools:
        name = tool.get("name")
        if not isinstance(name, str) or not _TOOL_NAME.fullmatch(name) or name in duplicates:
            continue
        if name in named:
            del named[name]
            duplicates.add(name)
        else:
            named[name] = tool
    return named


def _unusable(tools: list[dict[str, Any]]) -> set[str]:
    """Unsupported or ambiguous names, used internally for counts only."""
    return {repr(tool.get("name")) for tool in tools} - {repr(name) for name in _named(tools)}


def _arguments(tool: dict[str, Any]) -> Any:
    schema = tool.get("inputSchema")
    return schema.get("properties") or None if isinstance(schema, dict) else None


def renames(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]) -> list[list[str]]:
    """Pairs of an old and a new name that look like one tool.

    A pair needs the same arguments, or names that are nearly the same. A name is used once. This is
    only a hint for the reader: the new name is reported as a new tool either way.
    """
    gone, fresh = sorted(before.keys() - after.keys()), sorted(after.keys() - before.keys())
    scored = []
    for old in gone:
        for new in fresh:
            likeness = difflib.SequenceMatcher(None, old, new).ratio()
            same = _arguments(before[old]) is not None and _arguments(before[old]) == _arguments(after[new])
            if same or likeness >= _RENAME_LIKENESS:
                scored.append((not same, -likeness, old, new))
    pairs: list[list[str]] = []
    for _, _, old, new in sorted(scored):
        if all(old != pair[0] and new != pair[1] for pair in pairs):
            pairs.append([old, new])
    return sorted(pairs)


def drift_for(
    repository: Path, source: str, package: str, list_tools: ListTools, generate: Generate | None
) -> DriverDrift:
    """Compare a profile with the release it was reviewed against and with the newest one."""
    profile = json.loads((repository / source).read_text(encoding="utf-8"))
    drift = DriverDrift(profile["id"], package, source)
    # One release that does not start must not hide what the other one lists.
    releases: dict[str, list[dict[str, Any]]] = {}
    errors: dict[str, str] = {}
    for release, version in (("reviewed", str(profile["referenceVersion"])), ("newest", "latest")):
        try:
            releases[release] = list_tools(package, version)
        except DriftError as error:
            errors[release] = str(error)
    if not releases:
        drift.error = errors["reviewed"]
        return drift
    issues = [f"the {release} release was not checked: {error}" for release, error in errors.items()]
    for release, tools in releases.items():
        if _unusable(tools):
            issues.append(f"the {release} release lists unsupported or ambiguous tool names")
    drift.error = "; ".join(issues)
    listed = {tool.get("name") for tool in profile.get("tools", [])}
    pinned = _named(releases.get("reviewed", []))
    drift.unmapped_pinned_tools = sorted(pinned.keys() - listed)
    if "newest" not in releases:
        return drift
    upstream = releases["newest"]
    newest = _named(upstream)
    valid = set(newest)
    # A name a profile cannot hold is still a new tool. Only its count is reported, because the
    # name is upstream text.
    # Without the reviewed list nobody can tell which of them are new.
    if "reviewed" in releases:
        # A reviewed name the newest release repeats is ambiguous, not new.
        known = {repr(tool.get("name")) for tool in releases["reviewed"]}
        drift.skipped_tools = len(_unusable(upstream) - known)
    drift.new_tools = sorted(valid - listed)
    if "reviewed" in releases and not any(_unusable(tools) for tools in releases.values()):
        # Removal and rename require two complete, unambiguous inventories.
        # A profile also types tools a server lists only behind an option.
        drift.removed_tools = sorted(pinned.keys() - valid)
        drift.renamed_tools = renames(pinned, newest)
    if not drift.new_tools or generate is None:
        return drift
    slug = profile["id"].removeprefix("browser.")
    server = ((profile.get("match") or {}).get("mcpServerNames") or [slug])[0]
    fresh = [tool for name, tool in newest.items() if name in drift.new_tools]
    # The builder refuses a shipped id, so it drafts under a scratch slug that the rows then lose.
    draft_slug = f"drift-{slug}"
    try:
        draft = generate(draft_slug, server, str(profile.get("name", slug)), fresh)
    except DriftError as error:
        drift.error = "; ".join(filter(None, [drift.error, f"draft unavailable: {error}"]))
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


def check(repository: Path, list_tools: ListTools, generate: Generate | None) -> list[DriverDrift]:
    return [
        drift_for(repository, pin.source, pin.project, list_tools, generate)
        for pin in browser_driver_pins(repository)
        if pin.kind == "npm"
    ]


UNCHECKED_INTRO = "No changed tools were found, but some drivers could not be checked this run."


def issue_body(drifts: list[DriverDrift]) -> str | None:
    """The issue body, or None when every driver was checked and none has drifted.

    A driver that could not be listed is not a clean check: its body keeps the issue open, so an
    outage never reads as "every tool is mapped".
    """
    changed = [drift for drift in drifts if drift.has_drift]
    unlisted = [drift for drift in drifts if drift.error and not drift.has_drift]
    if not changed and not unlisted:
        return None
    lines = [f"## {ISSUE_TITLE}", ""]
    if changed:
        lines += [
            "The tools these drivers list no longer match their first-party profiles. Until a reviewed "
            "profile change maps a new or renamed tool, each call to it is an unclassified review.",
            "",
        ]
        if any(drift.patch or drift.gate_rows for drift in changed):
            lines += [
                "The patch and gate rows below are drafts from the Extension Builder: check every verb, add the "
                "rows to `tests/fixtures/benign_false_positive_gate.json`, then set `referenceVersion`.",
                "",
            ]
    else:
        lines += [UNCHECKED_INTRO, ""]
    for drift in changed:
        lines += [f"### `{drift.driver_id}` (`{drift.package}`)", ""]
        if drift.new_tools:
            lines.append("New tools: " + ", ".join(f"`{name}`" for name in drift.new_tools))
        if drift.renamed_tools:
            lines.append("Probably renamed: " + ", ".join(f"`{old}` to `{new}`" for old, new in drift.renamed_tools))
        if drift.unmapped_pinned_tools:
            names = ", ".join(f"`{name}`" for name in drift.unmapped_pinned_tools)
            lines.append(f"Missing from the profile since its reviewed release: {names}")
        if drift.removed_tools:
            lines.append("No longer listed: " + ", ".join(f"`{name}`" for name in drift.removed_tools))
        if drift.skipped_tools:
            lines.append(f"New tools whose names a profile cannot hold: {drift.skipped_tools}")
        if drift.error:
            lines.append(f"Not complete: {drift.error}.")
        if drift.patch:
            lines += ["", "<details><summary>Profile patch</summary>", ""]
            lines += [*_fenced("diff", drift.patch.rstrip()), "", "</details>"]
        if drift.gate_rows:
            rows = json.dumps(drift.gate_rows, indent=2)
            lines += ["", "<details><summary>Draft gate rows</summary>", ""]
            lines += [*_fenced("json", rows), "", "</details>"]
        lines.append("")
    if unlisted:
        lines.append("Not checked: " + ", ".join(f"`{drift.driver_id}` ({drift.error})" for drift in unlisted))
        lines.append("")
    return "\n".join(lines)


def _fenced(language: str, text: str) -> list[str]:
    """A code block no backtick run inside ``text`` can close, so drafts never render as markdown."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}{language}", text, fence]


def _tool_names(value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) > _TOOL_LIMIT:
        raise DriftError("the drift report lists tools in an unknown shape")
    if not all(isinstance(name, str) and _TOOL_NAME.fullmatch(name) for name in value):
        raise DriftError("the drift report lists a tool name that is not a slug")
    return sorted(set(value))


def _renamed_pairs(value: Any) -> list[list[str]]:
    if not isinstance(value, list) or len(value) > _TOOL_LIMIT:
        raise DriftError("the drift report lists renamed tools in an unknown shape")
    for pair in value:
        if not isinstance(pair, list) or len(pair) != 2:
            raise DriftError("the drift report lists renamed tools in an unknown shape")
        _tool_names(pair)
    return sorted(value)


def report_drifts(repository: Path, report: Any) -> list[DriverDrift]:
    """Rebuild the drifts from a report the upstream job wrote, trusting nothing in it.

    The job that runs upstream packages writes the report, so a compromised package can write any
    bytes there. Each driver must be one this repository pins, with its shipped id and package;
    every pinned driver must be present, so a short report can never close the issue; tool names
    must be slugs; an error must be plain text; and drafts are only ever shown inside code blocks.
    """
    if not isinstance(report, dict) or report.get("schema") != SCHEMA or not isinstance(report.get("drivers"), list):
        raise DriftError("the drift report has no known schema")
    pins: dict[str, tuple[str, str]] = {}
    for pin in browser_driver_pins(repository):
        if pin.kind == "npm":
            profile = json.loads((repository / pin.source).read_text(encoding="utf-8"))
            pins[pin.source] = (profile["id"], pin.project)
    drifts: list[DriverDrift] = []
    for entry in report["drivers"]:
        if not isinstance(entry, dict) or pins.get(entry.get("source")) != (
            entry.get("driver_id"),
            entry.get("package"),
        ):
            raise DriftError("the drift report names a driver this repository does not pin")
        drift = DriverDrift(entry["driver_id"], entry["package"], entry["source"])
        drift.new_tools = _tool_names(entry.get("new_tools", []))
        drift.removed_tools = _tool_names(entry.get("removed_tools", []))
        drift.unmapped_pinned_tools = _tool_names(entry.get("unmapped_pinned_tools", []))
        drift.renamed_tools = _renamed_pairs(entry.get("renamed_tools", []))
        skipped = entry.get("skipped_tools", 0)
        if type(skipped) is not int or not 0 <= skipped <= _TOOL_LIMIT:
            raise DriftError("the drift report counts skipped tools in an unknown shape")
        drift.skipped_tools = skipped
        error = entry.get("error") or ""
        drift.error = error if isinstance(error, str) and _ERROR_TEXT.fullmatch(error) else "unreadable error"
        patch = entry.get("patch") or ""
        drift.patch = patch if isinstance(patch, str) and len(patch) <= _PATCH_LIMIT else ""
        rows = entry.get("gate_rows") or []
        drift.gate_rows = [row for row in rows if isinstance(row, dict)][:_TOOL_LIMIT] if isinstance(rows, list) else []
        drifts.append(drift)
    if sorted(drift.source for drift in drifts) != sorted(pins):
        raise DriftError("the drift report does not cover every pinned driver exactly once")
    return drifts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repository", type=Path, default=REPOSITORY)
    parser.add_argument("--json", type=Path, help="write the machine-readable report here")
    parser.add_argument(
        "--issue-body",
        type=Path,
        help="write the issue body here unless every driver was checked and none has drifted",
    )
    parser.add_argument(
        "--render-report",
        type=Path,
        help="rebuild the issue body from a report another job wrote; always writes --issue-body",
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="exit 1 on tool drift or an incomplete driver check",
    )
    parser.add_argument(
        "--no-draft",
        action="store_true",
        help="only compare the tool lists; do not ask the Extension Builder for a patch",
    )
    args = parser.parse_args(argv)
    if args.render_report:
        if not args.issue_body:
            parser.error("--render-report needs --issue-body")
        try:
            report = json.loads(args.render_report.read_text(encoding="utf-8"))
            reported = report_drifts(args.repository, report)
        except (OSError, ValueError, DriftError) as error:
            print(f"refusing the drift report: {error}", file=sys.stderr)
            return 2
        body = issue_body(reported)
        args.issue_body.write_text(body or "\n", encoding="utf-8")
        return 1 if args.fail_on_drift and body is not None else 0
    drifts = check(args.repository, npx_list_tools, None if args.no_draft else cli_generate)
    if args.json:
        report = {"schema": SCHEMA, "drivers": [drift.__dict__ for drift in drifts]}
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if not drifts:
        print("::error::No first-party browser driver was found to check.", file=sys.stderr)
        return 1 if args.fail_on_drift else 0
    body = issue_body(drifts)
    if body is None:
        print("Every first-party browser driver was checked and every tool list matches.")
        return 0
    if args.issue_body:
        args.issue_body.write_text(body, encoding="utf-8")
    print(body, end="")
    if args.fail_on_drift and any(drift.has_drift or drift.error for drift in drifts):
        print("::error::A first-party browser driver no longer matches its profile.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
