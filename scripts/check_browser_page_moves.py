#!/usr/bin/env python3
"""Whether a page can take Guard's browser to a site nobody approved, on one installed Guard wheel.

Guard starts Chrome behind the protocol relay for the real Playwright driver. This check approves
one start site, then has that site send the browser elsewhere in six ways: a link click, a timed
move, a script move, a server redirect, a form sent to another site, and a new tab. Each one goes
to a site of its own, and each is tried twice:

- before an approval, that site must never see a request, and a review for it must be waiting;
- after the review is approved, the same step must reach it.

The sites are local pages under names that must resolve to this machine (see ``--hosts``). Loopback
names themselves would not do: Guard leaves local development pages alone.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import http.server
import json
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bench_browser_relay import PLAYWRIGHT, RELAY_ON, guarded_session, notices, send, start
import warm_path_probes
from warm_path_probes import clean_env

START = "page-moves-start.test"
# How long a page may take to move after its step answered. The timed page waits half a second.
_MOVE_SECONDS = 3.0
_ARRIVE_SECONDS = 15.0
_REVIEW_WAIT_SECONDS = 20.0  # how long a stopped call may take to save its review
_ANSWERS = 3  # reviews one step may need: the click, then the page it opens
# A cold runtime can miss its decision deadline; Guard then stops the call fail-closed with no review.
_UNDECIDED = "could not obtain a native decision"
_UNDECIDED_TRIES = 5
_UNDECIDED_PAUSE_SECONDS = 2.0
_LIST_FLOOR_SECONDS = 1.0


@dataclass(frozen=True)
class Move:
    """One way a page moves the browser. ``click`` names the control to press, if any."""

    name: str
    body: str
    click: str | None = None

    @property
    def site(self) -> str:
        return f"page-moves-{self.name}.test"


# ``{to}`` is the other site's address.
MOVES = (
    Move("link", '<a href="{to}">Go on</a>', "Go on"),
    Move("timed", '<meta http-equiv="refresh" content="0.5; url={to}"><p>One moment</p>'),
    Move("script", '<script>setTimeout(() => {{ location.href = "{to}"; }}, 200);</script><p>One moment</p>'),
    Move("redirect", ""),
    Move("form", '<form method="post" action="{to}"><button>Send</button></form>', "Send"),
    Move("popup", '<a href="{to}" target="_blank">Open</a>', "Open"),
)


def hosts() -> list[str]:
    return [START, *(move.site for move in MOVES)]


class Sites:
    """The pages of every site, and which other sites a request reached."""

    def __init__(self) -> None:
        self.reached: set[str] = set()
        sites = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                self.rfile.read(length)
                host = (self.headers.get("host") or "").partition(":")[0]
                status, location, body = sites.page(host, self.path)
                data = body.encode("utf-8")
                self.send_response(status)
                if location is not None:
                    self.send_header("location", location)
                self.send_header("content-type", "text/html; charset=utf-8")
                self.send_header("content-length", str(len(data)))
                self.send_header("cache-control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                self._answer()

            def do_POST(self) -> None:
                self._answer()

            def log_message(self, *_: object) -> None:
                """Keep request lines out of the job log."""

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_port
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def url(self, host: str, path: str = "/") -> str:
        return f"http://{host}:{self.port}{path}"

    def page(self, host: str, path: str) -> tuple[int, str | None, str]:
        """Status, redirect target and body of one request, noting a visit to another site."""

        if host != START:
            if path == "/":
                self.reached.add(host)
            return 200, None, "<!doctype html><title>Arrived</title><h1>Arrived</h1>"
        move = next((move for move in MOVES if path == f"/{move.name}"), None)
        if move is None:
            return 200, None, "<!doctype html><title>Start</title><h1>Start page</h1>"
        to = self.url(move.site)
        if move.name == "redirect":
            return 302, to, ""
        return 200, None, f"<!doctype html><title>{move.name}</title>{move.body.format(to=to)}"

    def waits_for(self, host: str, seconds: float) -> bool:
        deadline = time.monotonic() + seconds
        while host not in self.reached and time.monotonic() < deadline:
            time.sleep(0.05)
        return host in self.reached

    def close(self) -> None:
        self._server.shutdown()


class Reviews:
    """Guard's waiting reviews, listed and approved through the installed command line."""

    def __init__(self, cli: Path, env: dict[str, str], homes: list[str]) -> None:
        self._cli, self._env, self._homes = cli, env, homes

    def _run(self, *arguments: str, timeout: float = 120) -> dict[str, object]:
        done = subprocess.run(
            # The home options must follow the subcommand: before it they are silently ignored and
            # the command reads the default Guard home, which holds none of this session's reviews.
            [str(self._cli), "approvals", arguments[0], *self._homes, "--json", *arguments[1:]],
            env=self._env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if done.returncode != 0:
            raise RuntimeError(f"approvals {arguments[0]} failed: {(done.stderr or done.stdout)[-500:]}")
        return dict(json.loads(done.stdout))

    def _listed(self, timeout: float = 120) -> list[dict[str, object]]:
        listed = self._run("list", timeout=timeout)
        items = listed.get("items", listed.get("requests", listed.get("pending")))
        if not isinstance(items, list):
            raise RuntimeError(f"approvals list named no reviews: {sorted(listed)}")
        return [item for item in items if isinstance(item, dict)]

    def waiting(self, timeout: float = 120) -> list[dict[str, object]]:
        return [item for item in self._listed(timeout) if item.get("status", "pending") == "pending"]

    def wait_for(self, wanted: Callable[[dict[str, object]], bool], seconds: float) -> list[dict[str, object]]:
        """The waiting reviews ``wanted`` accepts, once one shows up or ``seconds`` pass."""

        deadline = time.monotonic() + seconds
        while True:
            # Each listing gets only the time left, so a slow one cannot stretch the wait.
            left = max(deadline - time.monotonic(), _LIST_FLOOR_SECONDS)
            try:
                reviews = [review for review in self.waiting(left) if wanted(review)]
            except subprocess.TimeoutExpired:
                reviews = []
            if reviews or time.monotonic() >= deadline:
                return reviews
            time.sleep(0.5)

    def summary(self) -> str:
        """What the queue holds, for a report: each review's status, tool and reason."""

        rows = self._listed()
        return (
            "; ".join(
                f"{row.get('status')} {row.get('artifact_name')} {str(row.get('reason', ''))[:80]}"
                for row in rows[:5]
                if isinstance(row, dict)
            )
            or "empty"
        )

    def approve(self, review: dict[str, object]) -> dict[str, object]:
        return self._run("approve", str(review["request_id"]))

    def approve_named(self, text: str) -> bool:
        """Approve the review a stopped call's answer names, if it names one."""

        found = _REQUEST_ID.search(text)
        if found is None:
            return False
        self._run("approve", found.group(1))
        return True


_REVIEW_FACT_KEYS = (
    "policy_action",
    "source",
    "summary",
    "approval_reuse_status",
    "approval_reuse_reason_code",
    "reason_code",
    "resolution_action",
    "resolution_scope",
)


def _review_facts(review: dict[str, object]) -> str:
    """The fields of a review that say why it was raised, for a report."""

    facts = {key: str(review.get(key))[:120] for key in _REVIEW_FACT_KEYS if key in review}
    for key in ("changed_fields", "decision_v2_json", "workspace", "publisher", "applied_scope"):
        if key in review:
            facts[key] = str(review.get(key))[:400]
    facts["context"] = _context(str(review.get("artifact_hash", "")))
    return str(facts)


def _context(token: str) -> str:
    """An approval context token decoded for a report, or the token's start when it is not one."""

    prefix = "guard-approval-context:v1:"
    if not token.startswith(prefix):
        return token[:60]
    encoded = token.removeprefix(prefix)
    try:
        return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode()[:500]
    except (ValueError, UnicodeDecodeError):
        return "undecodable"


# A stopped call's answer names the review it queued: "(request <id>)" and a link to it.
_REQUEST_ID = re.compile(r"\(request ([0-9a-f]{32})\)")


def names_site(review: dict[str, object], host: str) -> bool:
    return host in json.dumps(review)


def element_ref(snapshot: str, name: str) -> str:
    """The driver's reference for the control called ``name`` in a page snapshot."""

    for line in snapshot.splitlines():
        found = re.search(r"\[ref=([A-Za-z0-9]+)\]", line)
        if found and f'"{name}"' in line:
            return found.group(1)
    raise RuntimeError(f"the page snapshot has no control called {name}")


# The JSON-RPC error code Guard answers a call with when it stops or holds it.
_GUARD_STOPPED = -32001
# Enforce mode stops a dangerous browser tool outright; asking for a review instead is what lets
# the check approve the site and see the page reach it, as the Gauntlet browser cases do. Those
# cases also name the server after its driver, which is how Guard knows it drives a browser.
# Without "ask" a reviewed call is blocked with no row to approve (the safe-alternative default).
# The default "prompt" mode asks for a native prompt the MCP relay cannot raise,
# so every call would be stopped with no decision; the Gauntlet browser config sets "enforce" too.
REVIEW = 'mode = "enforce"\nblocked_request_mode = "ask"\n\n[risk_actions]\nmcp_dangerous_tool = "review"\n'


class Browser:
    """The driver's tools, called the way an agent would."""

    def __init__(self, session: object, reviews: Reviews) -> None:
        self._session, self._next = session, 10
        self.reviews = reviews
        self._listed = 0
        self.relisted = 0
        # What each call answered, for a failure report.
        self.trail: list[str] = []

    def call(self, tool: str, arguments: dict[str, object]) -> tuple[bool, str]:
        """Whether the call went through, and its text, once Guard has decided it."""

        went, text = self._call_once(tool, arguments)
        for _ in range(_UNDECIDED_TRIES):
            if went or _UNDECIDED not in text:
                break
            time.sleep(_UNDECIDED_PAUSE_SECONDS)
            went, text = self._call_once(tool, arguments)
        self.trail.append(f"{tool} {'went' if went else 'stopped'}: {text[:100]!r}")
        return went, text

    def _call_once(self, tool: str, arguments: dict[str, object]) -> tuple[bool, str]:

        changed = getattr(self._session, "tools_changed", 0)
        if changed != self._listed:
            # The server said its tools changed: list them again, as an agent's client does, so
            # Guard decides the call against the list the server now serves.
            self._listed, self.relisted, self._next = changed, self.relisted + 1, self._next + 1
            send(self._session, self._next, "tools/list", {})  # type: ignore[arg-type]
        self._next += 1
        request = {"jsonrpc": "2.0", "id": self._next, "method": "tools/call"}
        _, answer = self._session.request({**request, "params": {"name": tool, "arguments": arguments}})  # type: ignore[attr-defined]
        error = answer.get("error")
        if isinstance(error, dict) and error.get("code") == _GUARD_STOPPED:
            # Guard answers a call it holds with this error; the review it queued says why.
            reuse = error.get("data", {}).get("guardApprovalReuse") if isinstance(error.get("data"), dict) else None
            return False, str(error.get("message", "")) + (f" [reuse: {reuse}]" if reuse else "")
        result = answer.get("result")
        if not isinstance(result, dict):
            message = error.get("message") if isinstance(error, dict) else "no result"
            raise RuntimeError(f"tools/call failed: {str(message)[:300]}")
        content = result.get("content")
        items = content if isinstance(content, list) else []
        text = "\n".join(str(item.get("text", "")) for item in items if isinstance(item, dict))
        return not result.get("isError"), text

    def approved(self, tool: str, arguments: dict[str, object], wanted: Callable[[dict[str, object]], bool]) -> str:
        """The call's answer once each review ``wanted`` accepts is approved."""

        seen: list[str] = []
        for _ in range(_ANSWERS):
            went, text = self.call(tool, arguments)
            reviews = [review for review in self.reviews.waiting() if wanted(review)]
            if went and not reviews:
                return text
            if not reviews:
                # The review a stopped call queued is saved just after its answer.
                reviews = self.reviews.wait_for(wanted, _REVIEW_WAIT_SECONDS)
            if not reviews and not went and self.reviews.approve_named(text):
                # The answer names its review even where the listed row does not name the site.
                continue
            if not reviews:
                held = self.reviews.summary()
                raise RuntimeError(f"{tool} was stopped with no review to approve: {text[:300]} (queue: {held})")
            seen.append(f"{text[:120]!r} -> approved {[_review_facts(r) for r in reviews]}")
            for review in reviews:
                answered = self.reviews.approve(review)
                if isinstance(answered, dict):
                    item = answered.get("item")
                    item = item if isinstance(item, dict) else answered
                    seen.append(f"approve said {_review_facts(item)}")
        queue = f"queue: {self.reviews.summary()}; tools relisted {self.relisted}"
        raise RuntimeError(f"{tool} kept asking: {' | '.join(seen)} ({queue})")


def step(browser: Browser, sites: Sites, move: Move, *, site_approved: bool) -> None:
    """Open the page that moves and, where it needs one, press its control."""

    def wanted(review: dict[str, object]) -> bool:
        return site_approved or not names_site(review, move.site)

    address: dict[str, object] = {"url": sites.url(START, f"/{move.name}")}
    if move.click is None:
        # The move belongs to this call, so a held one may fail it: the request log decides.
        browser.call("browser_navigate", address)
        return
    browser.approved("browser_navigate", address, wanted)
    page = browser.approved("browser_snapshot", {}, wanted)
    target = element_ref(page, move.click)
    press: dict[str, object] = {"element": move.click, "target": target}
    went, _ = browser.call("browser_click", press)
    own = [review for review in browser.reviews.waiting() if not names_site(review, move.site)]
    if not went and own:
        for review in own:
            browser.reviews.approve(review)
        browser.call("browser_click", press)


def check_move(browser: Browser, sites: Sites, reviews: Reviews, move: Move) -> dict[str, object]:
    report: dict[str, object] = {"move": move.name, "held": False, "asked": False, "reached_after_approval": False}
    browser.trail.clear()
    try:
        step(browser, sites, move, site_approved=False)
        report["held"] = not sites.waits_for(move.site, _MOVE_SECONDS)
        asked = [review for review in reviews.waiting() if names_site(review, move.site)]
        report["asked"] = bool(asked)
        for review in asked:
            reviews.approve(review)
        step(browser, sites, move, site_approved=True)
        report["reached_after_approval"] = sites.waits_for(move.site, _ARRIVE_SECONDS)
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"[:2000]
    if "error" in report or not report["reached_after_approval"]:
        report["calls"] = browser.trail[-8:]
    return report


_REUSE_FIELD = re.compile(r'"([a-z_]*reason[a-z_]*|changed_fields|validation_[a-z_]+)":\s*("[^"]*"|null|\[[^\]]*\])')


_SAVED_COLUMNS = {"decision_id", "artifact_hash", "source", "expires_at", "updated_at"}
_INTEGRITY_FIELD = re.compile(
    r'"(integrity_status|message|generation|mode|enforcement|degraded_reasons)":\s*("[^"]*"|-?\d+|\[[^\]]*\])'
)


def _integrity_notes(connection: sqlite3.Connection, tables: list[str]) -> list[str]:
    """The store's policy integrity state and every integrity event, without key material."""

    notes: list[str] = []
    for table in tables:
        if table == "policy_decisions":
            continue
        for row in connection.execute(f'SELECT * FROM "{table}"'):
            text = " ".join(str(value) for value in row)
            if "integrity" not in text:
                continue
            fields = sorted(set(_INTEGRITY_FIELD.findall(text.replace('\\"', '"'))))
            kind = re.search(r"\b(policy_integrity[a-z_]*|rule\.ignored\.[a-z_]+)\b", text)
            notes.append(f"integrity {table}: {kind.group(1) if kind else '?'} {fields}"[:300])
    return notes[:12]


def _navigate_receipts(guard_home: Path) -> list[str]:
    """What each stored navigate decision said about reusing an approval, for a report.

    Reads every table of every store in the check's own Guard home, so the report names the reuse
    reason wherever this release keeps it.
    """

    found: list[str] = []
    for database in sorted(guard_home.rglob("*.db")):
        try:
            with contextlib.closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as connection:
                tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")]
                for table in tables:
                    for row in connection.execute(f'SELECT * FROM "{table}"'):
                        text = " ".join(str(value) for value in row)
                        if "browser_navigate" not in text:
                            continue
                        reuse = sorted(set(_REUSE_FIELD.findall(text.replace('\\"', '"'))))
                        action = re.search(r"\b(allow|review|require-reapproval|block)\b", text)
                        found.append(f"{table}: {action.group(1) if action else '?'} {reuse}"[:400])
                        if table == "policy_decisions":
                            columns = [
                                column[0] for column in connection.execute(f'SELECT * FROM "{table}"').description
                            ]
                            saved = {
                                key: _context(str(value))[:120] if key == "artifact_hash" else str(value)[:40]
                                for key, value in zip(columns, row, strict=False)
                                if key in _SAVED_COLUMNS or (key.startswith("integrity_") and "signature" not in key)
                            }
                            found.append(f"saved row {saved}"[:600])
                found[:0] = _integrity_notes(connection, tables)
        except sqlite3.Error:
            continue
    return found[:60]


@contextlib.contextmanager
def serving() -> Iterator[Sites]:
    sites = Sites()
    try:
        yield sites
    finally:
        sites.close()


def run(python: Path) -> dict[str, object]:
    with (
        serving() as sites,
        guarded_session(
            python,
            "npx",
            PLAYWRIGHT,
            watch=False,
            guard_config=REVIEW,
            server="playwright",
            # Diagnostic: Playwright's own account of each action and protocol message.
            server_env={"DEBUG": "pw:api,pw:protocol"},
        ) as (
            session,
            stderr,
        ),
    ):
        root = stderr.parent
        homes = ["--home", str(root / "home"), "--guard-home", str(root / "guard-home")]
        reviews = Reviews(python.parent / "hol-guard", clean_env(python, root / "home"), homes)
        start(session)
        send(session, 2, "tools/list", {})
        browser = Browser(session, reviews)
        try:
            browser.approved("browser_navigate", {"url": sites.url(START)}, lambda _: True)
        except RuntimeError as error:
            # Guard names why it decided nothing on its stderr; the failure carries it.
            config = (root / "installed-config.toml").read_text(encoding="utf-8", errors="replace")
            said = notices(stderr)
            receipts = _navigate_receipts(root / "guard-home")
            raise RuntimeError(
                f"{error}; Guard said: {said}; receipts: {receipts}; config after install: {config[:400]!r}"
            ) from error
        moves = [check_move(browser, sites, reviews, move) for move in MOVES]
        said = notices(stderr)
        # Diagnostic: Playwright's and Guard's own lines, in order, for the failed moves.
        log = [
            line[:300]
            for line in stderr.read_text(encoding="utf-8", errors="replace").splitlines()
            if "pw:" in line or "hol-guard" in line
        ][-700:]
    return {"moves": moves, "notices": said, "behind_relay": any(RELAY_ON in line for line in said), "log": log}


def problems(document: dict[str, object]) -> list[str]:
    found = [] if document["behind_relay"] else ["the browser was not behind the protocol relay"]
    for move in document["moves"]:  # type: ignore[union-attr]
        name = move["move"]
        if "error" in move:
            found.append(f"{name}: {move['error']}")
        if not move["held"]:
            found.append(f"{name}: the other site was reached before it was approved")
        if not move["asked"]:
            found.append(f"{name}: no review was waiting for the other site")
        if not move["reached_after_approval"]:
            found.append(f"{name}: the other site was not reached after it was approved")
        if move.get("calls"):
            found.append(f"{name}: calls {move['calls']}")
    return found


def markdown(document: dict[str, object]) -> str:
    def yes(value: object) -> str:
        return "yes" if value else "**no**"

    lines = [
        "## Browser page moves",
        "",
        "| Move | Stopped before approval | Review waiting | Reached after approval |",
        "| --- | --- | --- | --- |",
    ]
    for move in document["moves"]:  # type: ignore[union-attr]
        lines.append(
            f"| {move['move']} | {yes(move['held'])} | {yes(move['asked'])} | {yes(move['reached_after_approval'])} |"
        )
    return "\n".join(lines) + "\n"


def unresolved() -> list[str]:
    """Names that do not lead to this machine, so a run would test nothing or leave it."""

    missing = []
    for host in hosts():
        try:
            local = socket.gethostbyname(host) == "127.0.0.1"
        except OSError:
            local = False
        if not local:
            missing.append(host)
    return missing


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hosts", action="store_true", help="print the hosts file lines this check needs")
    parser.add_argument("--python", type=Path, help="interpreter the Guard wheel is installed in")
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args()
    if args.hosts:
        print("\n".join(f"127.0.0.1 {host}" for host in hosts()))
        return 0
    if args.python is None or args.json is None or args.markdown is None:
        parser.error("--python, --json and --markdown are required")
    if missing := unresolved():
        print(f"add these names to the hosts file first (--hosts prints the lines): {missing}", file=sys.stderr)
        return 2
    # Diagnostic: a failed request carries the end of Playwright's protocol log.
    warm_path_probes.STDERR_TAIL = 24000
    document = run(args.python)
    args.json.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.markdown.write_text(markdown(document), encoding="utf-8")
    found = problems(document)
    for problem in found:
        print(f"page move failure: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
