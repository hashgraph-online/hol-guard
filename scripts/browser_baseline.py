"""Count the browser asks a Guard store copy holds, as a baseline for browser changes.

Reads a *copy* of a Guard store and prints counts only:

- ``driver_launches``: package reviews raised when an agent tool started a browser driver package
  (the "step zero" ask before any browser action), by driver id, harness, outcome and whether the
  launch named an exact version or a floating one such as ``@latest``.
- ``shell_rows``: shell commands that name a browser driver, split into commands that start one and
  commands that only mention one, with the starting commands grouped by a fixed set of shapes.
- ``browser_asks`` (with ``--runtime``): browser tool calls the native runtime recognises, the share
  left unanswered, asks per driver id, and asks per workspace-day.

The tool never opens the live store (it refuses the path under ``HOL_GUARD_HOME`` or
``~/.hol-guard``), opens the copy read-only, and skips malformed rows. Output holds driver ids,
harness slugs, outcome names, shape names and numbers. No command text, web address, workspace or
argument value is printed.

Usage:

    sqlite3 ~/.hol-guard/guard.db ".backup /tmp/guard-copy.db"
    python scripts/browser_baseline.py /tmp/guard-copy.db [--runtime "$(command -v hol-guard-runtime)"]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shlex
import shutil
import sqlite3
import sys
import tempfile
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
_ROOT = _SCRIPTS.parent
_SPEC = importlib.util.spec_from_file_location("mine_browser_prompts", _SCRIPTS / "mine_browser_prompts.py")
assert _SPEC is not None and _SPEC.loader is not None
miner = importlib.util.module_from_spec(_SPEC)
sys.modules.setdefault(_SPEC.name, miner)
_SPEC.loader.exec_module(miner)

MiningError = miner.MiningError
DEFAULT_PROFILES = _ROOT / "contributions" / "browser-drivers"
_SLUG = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
_EXACT = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")
_SEPARATORS = frozenset(";|&\n")
_COLUMNS = (
    "request_id",
    "harness",
    "artifact_type",
    "artifact_name",
    "raw_command_text",
    "reason",
    "status",
    "resolution_action",
    "workspace",
    "created_at",
)
_RUNNERS = {"npx", "bunx", "pnpx"}
_EXEC_RUNNERS = {"npm", "pnpm", "yarn", "bun"}
_EXEC_VERBS = {"exec", "dlx", "x"}
_PLAYWRIGHT_CLI = {"playwright", "@playwright/test"}
_PLAYWRIGHT_VERBS = {"test", "install", "install-deps", "codegen", "show-report", "open", "screenshot", "pdf"}
_DRIVER_PROGRAMS = {"mcp-server-playwright": "browser.playwright-mcp", "chrome-devtools-mcp": "browser.chrome-devtools-mcp"}
_OUTCOMES = ("allowed", "denied", "pending", "expired", "other")
_PINS = ("exact", "floating", "no_version")


def driver_packages(profiles: Path) -> dict[str, str]:
    """Package name to driver id, from the shipped driver profiles."""
    packages: dict[str, str] = {}
    for path in sorted(profiles.glob("*.json")):
        try:
            profile = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        driver = profile.get("id") if isinstance(profile, dict) else None
        if not isinstance(driver, str):
            continue
        match = profile.get("match")
        for package in (match.get("packages") if isinstance(match, dict) else None) or []:
            if isinstance(package, str) and package:
                packages.setdefault(package, driver)
    return packages


def package_name(word: str) -> str:
    """``@scope/name@1.2`` and ``name@latest`` read as the package name."""
    start = 1 if word.startswith("@") else 0
    at = word.find("@", start)
    return word if at < 0 else word[:at]


def pin_kind(text: str, package: str) -> str:
    """``exact`` for ``package@1.2.3``, ``floating`` for any other tag, ``no_version`` without one."""
    pattern = re.compile(re.escape(package) + r"@([^\s\"'`,;)]*)")
    specs = [match.group(1) for match in pattern.finditer(text)]
    if not specs:
        return "no_version"
    return "exact" if all(_EXACT.fullmatch(spec) for spec in specs) else "floating"


def outcome(status: object, action: object) -> str:
    status_text = status.lower() if isinstance(status, str) else ""
    action_text = action.lower() if isinstance(action, str) else ""
    if status_text == "pending":
        return "pending"
    if status_text == "expired":
        return "expired"
    if status_text == "resolved" and action_text:
        return "allowed" if action_text.startswith("allow") else "denied"
    return "other"


def _slug(value: object) -> str:
    return value if isinstance(value, str) and _SLUG.fullmatch(value) else "other"


def _segments(command: str) -> list[str]:
    """Split at shell separators that sit outside quotes, so a quoted search pattern stays one word."""
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escaped = False
    comment = False
    for char in command:
        if comment:
            if char != "\n":
                continue
            comment = False
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote is not None:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "#" and (not current or current[-1].isspace()):
            # A shell comment runs to the next newline and starts nothing.
            comment = True
            continue
        elif char in _SEPARATORS:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    parts.append("".join(current))
    return [part for part in parts if part.strip()]


def _closing_paren(command: str, start: int) -> int:
    depth = 1
    for index in range(start, len(command)):
        if command[index] == "(":
            depth += 1
        elif command[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    return len(command)


def _substitutions(command: str) -> list[str]:
    """Bodies of ``$(...)`` and backtick substitutions the shell would run. Single quotes keep them literal."""
    bodies: list[str] = []
    quote: str | None = None
    escaped = False
    index = 0
    while index < len(command):
        char = command[index]
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote == "'":
            quote = None if char == "'" else quote
        elif char == "'" and quote is None:
            quote = "'"
        elif char == '"':
            quote = None if quote == '"' else '"'
        elif char == "#" and quote is None and (index == 0 or command[index - 1].isspace()):
            newline = command.find("\n", index)
            index = len(command) if newline < 0 else newline
            continue
        elif char == "$" and command.startswith("(", index + 1) and not command.startswith("((", index + 1):
            end = _closing_paren(command, index + 2)
            bodies.append(command[index + 2 : end])
            index = end + 1
            continue
        elif char == "`":
            end = command.find("`", index + 1)
            end = len(command) if end < 0 else end
            bodies.append(command[index + 1 : end])
            index = end + 1
            continue
        index += 1
    return bodies


def _launch_segments(command: str, depth: int = 0) -> list[str]:
    """Every segment the shell would run, including those inside command substitutions."""
    parts = _segments(command)
    if depth < 4:
        for body in _substitutions(command):
            parts.extend(_launch_segments(body, depth + 1))
    return parts


def _words(segment: str) -> list[str]:
    try:
        words = shlex.split(segment, comments=False, posix=True)
    except ValueError:
        words = segment.split()
    while words and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0]):
        words.pop(0)
    return words


def _program(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".cmd", ".exe", ".bat", ".ps1"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _first_operand(words: list[str]) -> tuple[str | None, list[str]]:
    rest = iter(range(len(words)))
    for index in rest:
        word = words[index]
        if word in {"-p", "--package"}:
            next(rest, None)
            continue
        if word == "--" or word.startswith("-"):
            continue
        return word, words[index + 1 :]
    return None, []


def launch_shape(segment: str, packages: dict[str, str]) -> str | None:
    """The fixed shape name of a segment that starts a browser driver, or None."""
    words = _words(segment)
    if not words:
        return None
    program = _program(words[0])
    if program in _DRIVER_PROGRAMS:
        return "driver program"
    if program == "playwright":
        verb = words[1] if len(words) > 1 and words[1] in _PLAYWRIGHT_VERBS else "other"
        return f"playwright {verb}"
    if program in _RUNNERS:
        runner, args = program, words[1:]
    elif program in _EXEC_RUNNERS and len(words) > 1 and words[1] in _EXEC_VERBS:
        runner, args = f"{program} {words[1]}", words[2:]
    else:
        return None
    operand, after = _first_operand(args)
    if operand is None:
        return None
    name = package_name(operand)
    if name in packages or _program(operand) in _DRIVER_PROGRAMS:
        return f"{runner} driver package"
    if name in _PLAYWRIGHT_CLI:
        verb = after[0] if after and after[0] in _PLAYWRIGHT_VERBS else "other"
        return f"{runner} playwright {verb}"
    return None


def _mentions(text: str, packages: dict[str, str]) -> bool:
    lower = text.lower()
    return any(package.lower() in lower for package in packages) or any(
        word in lower for word in ("playwright", "chrome-devtools-mcp", "puppeteer")
    )


def _rows(store: Path) -> list[dict[str, object]]:
    connection = miner._read_only(store)
    # A cell that is not valid UTF-8 must not raise: SQLite's error text would carry the cell.
    connection.text_factory = lambda raw: raw.decode("utf-8", "replace")
    try:
        return _select_rows(connection)
    except sqlite3.Error:
        raise MiningError("The store copy could not be read.") from None
    finally:
        connection.close()


def _select_rows(connection: sqlite3.Connection) -> list[dict[str, object]]:
    tables = {row[0] for row in connection.execute("select name from sqlite_master where type = 'table'")}
    if "approval_requests" not in tables:
        return []
    columns = {row[1] for row in connection.execute("pragma table_info(approval_requests)")}
    select = ", ".join(name if name in columns else f"null as {name}" for name in _COLUMNS)
    cursor = connection.execute(f"select {select} from approval_requests")
    return [dict(zip(_COLUMNS, row, strict=True)) for row in cursor]


def _text(row: dict[str, object], *names: str) -> str:
    return " ".join(value for name in names if isinstance(value := row.get(name), str))


def driver_launches(rows: Iterable[dict[str, object]], packages: dict[str, str]) -> dict[str, object]:
    by_driver: dict[str, Counter[str]] = {}
    by_harness: Counter[str] = Counter()
    for row in rows:
        if row.get("artifact_type") != "package_request":
            continue
        name = row.get("artifact_name")
        # The stored name is "<manager> <intent> <package>". Only an execute intent starts a driver;
        # an install or sync of the same package does not.
        if not isinstance(name, str) or "execute" not in name.split():
            continue
        hit = next((package_name(word) for word in name.split() if package_name(word) in packages), None)
        if hit is None:
            continue
        counts = by_driver.setdefault(packages[hit], Counter())
        counts["total"] += 1
        counts[outcome(row.get("status"), row.get("resolution_action"))] += 1
        counts[pin_kind(_text(row, "raw_command_text", "reason"), hit)] += 1
        by_harness[_slug(row.get("harness"))] += 1
    return {
        "total": sum(counts["total"] for counts in by_driver.values()),
        "by_driver": {
            driver: {key: counts[key] for key in ("total", *_OUTCOMES, *_PINS)}
            for driver, counts in sorted(by_driver.items())
        },
        "by_harness": dict(sorted(by_harness.items())),
    }


def shell_rows(rows: Iterable[dict[str, object]], packages: dict[str, str]) -> dict[str, object]:
    shapes: Counter[str] = Counter()
    launch = mention = 0
    for row in rows:
        if row.get("artifact_type") == "package_request":
            continue
        command = row.get("raw_command_text")
        if not isinstance(command, str) or not _mentions(command, packages):
            continue
        found = [shape for part in _launch_segments(command) if (shape := launch_shape(part, packages))]
        if found:
            launch += 1
            shapes[found[0]] += 1
        else:
            mention += 1
    return {
        "total": launch + mention,
        "launch": launch,
        "mention": mention,
        "launch_shapes": dict(shapes.most_common()),
    }


def browser_asks(store: Path, rows: list[dict[str, object]], classify: miner.Classify) -> dict[str, object]:
    per_driver: Counter[str] = Counter()
    days: set[tuple[str, str]] = set()
    total = unanswered = 0
    with tempfile.TemporaryDirectory(prefix="guard-baseline-") as scratch:
        guard_home = Path(scratch)
        os.chmod(guard_home, 0o700)
        shutil.copyfile(store, guard_home / miner.STORE_FILE_NAME)
        for row in rows:
            request_id = row.get("request_id")
            if not isinstance(request_id, str) or not miner._REQUEST_ID.fullmatch(request_id):
                continue
            skeleton = miner._skeleton(classify(guard_home, request_id))
            if skeleton is None:
                continue
            total += 1
            per_driver[miner._identifier(skeleton.get("driver"))] += 1
            if outcome(row.get("status"), row.get("resolution_action")) in {"pending", "expired"}:
                unanswered += 1
            created = row.get("created_at")
            day = created[:10] if isinstance(created, str) else ""
            workspace = row.get("workspace")
            days.add((workspace if isinstance(workspace, str) else "", day))
    return {
        "total": total,
        "unanswered": unanswered,
        "unanswered_share": round(unanswered / total, 3) if total else 0.0,
        "per_driver": dict(per_driver.most_common()),
        "workspace_days": len(days),
        "asks_per_workspace_day": round(total / len(days), 2) if days else 0.0,
    }


def baseline(
    store: Path,
    *,
    profiles: Path = DEFAULT_PROFILES,
    classify: miner.Classify | None = None,
    live: Iterable[Path] | None = None,
) -> dict[str, object]:
    miner.refuse_live_store(store, miner.live_store_paths() if live is None else live)
    if not store.is_file():
        raise MiningError("No store copy at that path.")
    packages = driver_packages(profiles)
    if not packages:
        raise MiningError("No driver profiles with packages at that path.")
    rows = _rows(store)
    return {
        "rows": len(rows),
        "driver_launches": driver_launches(rows, packages),
        "shell_rows": shell_rows(rows, packages),
        "browser_asks": _browser_asks_or_unavailable(store, rows, classify),
    }


def _browser_asks_or_unavailable(
    store: Path, rows: list[dict[str, object]], classify: miner.Classify | None
) -> dict[str, object] | None:
    """Browser asks need the runtime to read the store. When it cannot, say so rather than drop the other counts."""
    if classify is None:
        return None
    try:
        return browser_asks(store, rows, classify)
    except (MiningError, OSError):
        return {"unavailable": True}


def render(report: dict[str, object]) -> str:
    launches = report["driver_launches"]
    shell = report["shell_rows"]
    assert isinstance(launches, dict) and isinstance(shell, dict)
    lines = [f"approval rows: {report['rows']}", f"driver launch reviews: {launches['total']}"]
    for driver, counts in launches["by_driver"].items():
        detail = ", ".join(f"{key} {value}" for key, value in counts.items() if key != "total" and value)
        lines.append(f"  {driver}: {counts['total']} ({detail})")
    for harness, count in launches["by_harness"].items():
        lines.append(f"  harness {harness}: {count}")
    lines.append(f"shell rows naming a driver: {shell['total']} (start one {shell['launch']}, mention {shell['mention']})")
    for shape, count in shell["launch_shapes"].items():
        lines.append(f"  {shape}: {count}")
    asks = report.get("browser_asks")
    if isinstance(asks, dict) and asks.get("unavailable"):
        lines.append("browser asks: unavailable (the runtime could not read this store copy)")
    elif isinstance(asks, dict):
        lines.append(
            f"browser asks: {asks['total']}, unanswered {asks['unanswered']} ({asks['unanswered_share']}), "
            f"{asks['asks_per_workspace_day']} per workspace-day over {asks['workspace_days']}"
        )
        for driver, count in asks["per_driver"].items():
            lines.append(f"  {driver}: {count}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("store", type=Path, help="a copy of the Guard store (never the live file)")
    parser.add_argument("--runtime", type=Path, help="the native runtime binary, to count browser tool calls")
    parser.add_argument("--profiles", type=Path, default=DEFAULT_PROFILES, help="the browser driver profiles")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)
    classify = miner.native_classifier(args.runtime) if args.runtime else None
    try:
        report = baseline(args.store, profiles=args.profiles, classify=classify)
    except MiningError as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
