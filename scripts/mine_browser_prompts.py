"""Group browser approval rows into candidate false-positive classes (BP-T187).

Reads a *copy* of a Guard store, asks the native runtime to classify each approval row with the
same ``browser-report-prompt`` command behind ``hol-guard browser report-prompt``, and groups the
browser rows by driver id, verb and reason codes. A class whose every row the user allowed is
printed as a candidate: the next step is a benign gate row and a live Gauntlet case, recorded in
the false-positive ledger (BP-T188).

The tool never opens the live store: it refuses a path that is the store under ``HOL_GUARD_HOME``
or ``~/.hol-guard``, opens the copy read-only, and hands the runtime a second private copy in a
temporary Guard home. Driver matching and projection stay in the native runtime; this script only
counts. Output carries driver ids, catalog tool names, verbs and reason codes. No web address,
argument value or command text is read from the runtime's reply or printed.

Usage:

    sqlite3 ~/.hol-guard/guard.db ".backup /tmp/guard-copy.db"
    python scripts/mine_browser_prompts.py /tmp/guard-copy.db --runtime "$(command -v hol-guard-runtime)"

Add ``--json`` for machine-readable output.

The counts in ``browser_prompt_stats`` join in by intent code: how often each browser intent was
raised, allowed and denied, on how many sites and drivers. That table keys sites and drivers by
digest only, so the join prints counts and never a site. An intent the user allowed and never
denied is flagged as a candidate alongside the approval-row classes. A store copy without the
table mines the same way and prints no counts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

STORE_FILE_NAME = "guard.db"
_IDENTIFIER = re.compile(r"[a-z][a-z0-9_.:-]{0,95}")
_TOOL = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}")
_REQUEST_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_NATIVE_TIMEOUT_SECONDS = 20
_REDACTED = "<redacted>"
NOT_A_BROWSER_CALL = "not_a_browser_call"

Classify = Callable[[Path, str], "dict[str, object] | None"]


class MiningError(Exception):
    """A refusal the caller should print and stop on."""


@dataclass
class BrowserClass:
    driver: str
    tool: str
    verb: str
    reason_codes: tuple[str, ...]
    rows: int = 0
    allowed: int = 0
    denied: int = 0
    pending: int = 0

    @property
    def candidate(self) -> bool:
        return self.rows > 0 and self.allowed == self.rows

    def as_dict(self) -> dict[str, object]:
        return {
            "driver": self.driver,
            "tool": self.tool,
            "verb": self.verb,
            "reason_codes": list(self.reason_codes),
            "rows": self.rows,
            "allowed": self.allowed,
            "denied": self.denied,
            "pending": self.pending,
            "candidate": self.candidate,
        }


@dataclass
class IntentCount:
    """One intent's summed ``browser_prompt_stats`` counts."""

    intent: str
    sites: int
    drivers: int
    raised: int
    allowed: int
    denied: int

    @property
    def candidate(self) -> bool:
        return self.allowed > 0 and self.denied == 0

    def as_dict(self) -> dict[str, object]:
        return {
            "intent": self.intent,
            "sites": self.sites,
            "drivers": self.drivers,
            "raised": self.raised,
            "allowed": self.allowed,
            "denied": self.denied,
            "candidate": self.candidate,
        }


def live_store_paths(environ: dict[str, str] | None = None) -> list[Path]:
    env = os.environ if environ is None else environ
    homes = [Path.home() / ".hol-guard"]
    if env.get("HOL_GUARD_HOME"):
        homes.insert(0, Path(env["HOL_GUARD_HOME"]))
    return [home / STORE_FILE_NAME for home in homes]


def refuse_live_store(store: Path, live: Iterable[Path]) -> None:
    resolved = store.resolve()
    for path in live:
        if path.exists() and (resolved == path.resolve() or _same_file(store, path)):
            raise MiningError("That is the live Guard store. Copy it first and pass the copy.")


def _same_file(left: Path, right: Path) -> bool:
    try:
        return os.path.samefile(left, right)
    except OSError:
        return False


def approval_rows(store: Path) -> list[tuple[str, str, str]]:
    """Request id, status and resolution action of every approval row in the copy."""
    connection = _read_only(store)
    try:
        tables = {row[0] for row in connection.execute("select name from sqlite_master where type = 'table'")}
        if "approval_requests" not in tables:
            return []
        columns = {row[1] for row in connection.execute("pragma table_info(approval_requests)")}
        status = "status" if "status" in columns else "null"
        action = "resolution_action" if "resolution_action" in columns else "null"
        query = f"select request_id, {status}, {action} from approval_requests order by request_id"
        return [
            (str(request_id), str(row_status or ""), str(row_action or ""))
            for request_id, row_status, row_action in connection.execute(query)
            if isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id)
        ]
    finally:
        connection.close()


def _read_only(store: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{store.resolve().as_uri()}?mode=ro&immutable=1", uri=True)


def prompt_counts(store: Path) -> list[IntentCount]:
    """The ``browser_prompt_stats`` counts summed per intent code. Sites and drivers are counted,
    never named: the table holds only their digests, and ``none`` marks a review with no site."""
    connection = _read_only(store)
    try:
        tables = {row[0] for row in connection.execute("select name from sqlite_master where type = 'table'")}
        if "browser_prompt_stats" not in tables:
            return []
        query = (
            "select intent, count(distinct case when site_digest != 'none' then site_digest end), "
            "count(distinct case when driver_digest != 'none' then driver_digest end), "
            "sum(raised), sum(allowed), sum(denied) from browser_prompt_stats group by intent"
        )
        counts = [
            IntentCount(intent, int(sites), int(drivers), int(raised or 0), int(allowed or 0), int(denied or 0))
            for intent, sites, drivers, raised, allowed, denied in connection.execute(query)
            if isinstance(intent, str) and _IDENTIFIER.fullmatch(intent)
        ]
    finally:
        connection.close()
    return sorted(counts, key=lambda item: (not item.candidate, -item.raised, item.intent))


def native_classifier(runtime: Path) -> Classify:
    def classify(guard_home: Path, request_id: str) -> dict[str, object] | None:
        request = json.dumps({"guard_home": str(guard_home), "request_id": request_id})
        try:
            completed = subprocess.run(
                [str(runtime), "browser-report-prompt", "--stdin"],
                input=request,
                capture_output=True,
                text=True,
                timeout=_NATIVE_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise MiningError("The runtime timed out classifying an approval row.") from error
        except OSError as error:
            raise MiningError("The runtime binary could not be started.") from error
        try:
            reply = json.loads(completed.stdout or "")
        except json.JSONDecodeError:
            return None
        return reply if isinstance(reply, dict) else None

    return classify


def _identifier(value: object) -> str:
    return value if isinstance(value, str) and _IDENTIFIER.fullmatch(value) else _REDACTED


def _class_key(skeleton: dict[str, object]) -> tuple[str, str, str, tuple[str, ...]]:
    driver = _identifier(skeleton.get("driver"))
    tool = skeleton.get("tool")
    tool = tool if isinstance(tool, str) and _TOOL.fullmatch(tool) else _REDACTED
    verb = skeleton.get("verb")
    if verb is None and skeleton.get("unclassified") is not None:
        verb_text = "unclassified:" + _identifier(skeleton.get("unclassified"))
    else:
        verb_text = _identifier(verb)
    codes = skeleton.get("reason_codes")
    reason_codes = tuple(sorted({_identifier(code) for code in codes})) if isinstance(codes, list) else ()
    return driver, tool, verb_text, reason_codes


def _outcome(status: str, action: str) -> str:
    """``allowed`` and ``denied`` are answers; a pending, expired or unanswered row is ``pending``."""
    if status.lower() == "pending" or not action:
        return "pending"
    return "allowed" if action.lower().startswith("allow") else "denied"


def _skeleton(reply: dict[str, object] | None) -> dict[str, object] | None:
    """The skeleton of a browser row, None for a row that is not a browser call.

    Any other refusal or a malformed reply stops the run: a wrong runtime or an unreadable copy
    would otherwise look like a store with no browser rows.
    """
    if reply is None:
        raise MiningError("The runtime did not answer with JSON.")
    if reply.get("ok") is not True:
        error = reply.get("error")
        if isinstance(error, dict) and error.get("code") == NOT_A_BROWSER_CALL:
            return None
        raise MiningError("The runtime could not classify an approval row.")
    skeleton = reply.get("skeleton")
    if not isinstance(skeleton, dict):
        raise MiningError("The runtime reply had no skeleton.")
    return skeleton


def mine(store: Path, classify: Classify, *, live: Iterable[Path] | None = None) -> list[BrowserClass]:
    """Group the browser rows in a store copy. ``classify`` answers like the native command."""
    refuse_live_store(store, live_store_paths() if live is None else live)
    if not store.is_file():
        raise MiningError("No store copy at that path.")
    rows = approval_rows(store)
    classes: dict[tuple[str, str, str, tuple[str, ...]], BrowserClass] = {}
    with tempfile.TemporaryDirectory(prefix="guard-mine-") as scratch:
        guard_home = Path(scratch)
        os.chmod(guard_home, 0o700)
        shutil.copyfile(store, guard_home / STORE_FILE_NAME)
        for request_id, status, action in rows:
            skeleton = _skeleton(classify(guard_home, request_id))
            if skeleton is None:
                continue
            key = _class_key(skeleton)
            entry = classes.setdefault(key, BrowserClass(*key))
            entry.rows += 1
            outcome = _outcome(status, action)
            setattr(entry, outcome, getattr(entry, outcome) + 1)
    return sorted(classes.values(), key=lambda item: (not item.candidate, -item.rows, item.driver, item.verb))


def render(classes: list[BrowserClass]) -> str:
    if not classes:
        return "No browser approval rows in this store copy."
    lines = ["candidate  rows  allowed  denied  pending  driver / tool / verb / reasons"]
    for item in classes:
        reasons = ",".join(item.reason_codes) or "-"
        lines.append(
            f"{'yes' if item.candidate else 'no':<9}  {item.rows:>4}  {item.allowed:>7}  {item.denied:>6}  "
            f"{item.pending:>7}  {item.driver} / {item.tool} / {item.verb} / {reasons}"
        )
    return "\n".join(lines)


def render_counts(counts: list[IntentCount]) -> str:
    if not counts:
        return "No browser prompt counts in this store copy."
    lines = ["candidate  raised  allowed  denied  sites  drivers  intent"]
    for item in counts:
        lines.append(
            f"{'yes' if item.candidate else 'no':<9}  {item.raised:>6}  {item.allowed:>7}  {item.denied:>6}  "
            f"{item.sites:>5}  {item.drivers:>7}  {item.intent}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("store", type=Path, help="a copy of the Guard store (never the live file)")
    parser.add_argument("--runtime", type=Path, required=True, help="the hol-guard native runtime binary")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args(argv)
    try:
        classes = mine(args.store, native_classifier(args.runtime))
        counts = prompt_counts(args.store)
    except MiningError as error:
        print(str(error), file=sys.stderr)
        return 2
    if args.json:
        payload = {
            "classes": [item.as_dict() for item in classes],
            "prompt_counts": [item.as_dict() for item in counts],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(render(classes))
        print()
        print(render_counts(counts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
