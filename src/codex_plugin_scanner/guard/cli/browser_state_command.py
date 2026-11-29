"""``hol-guard browser status|sites|grants``: what Guard remembers about browser use, and removing it.

Thin glue over the daemon's browser routes (``/v1/browser/...``, BP-T073). The native daemon owns
every rule: which rows are live, what a site block or forget covers, and the one-use proofs. Each
change previews first, shows what it touches, asks, then presents the preview's proof. Nothing here
can produce an allow.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol, TextIO

SESSIONS_PATH = "/v1/browser/sessions"
GRANTS_PATH = "/v1/browser/grants"
SITES_PATH = "/v1/browser/sites"
STATE_COMMANDS = frozenset({"status", "sites", "grants"})

_READ_TIMEOUT_S = 10.0


class BrowserClient(Protocol):
    def _get(self, path: str, *, timeout: float) -> dict[str, object]: ...

    def _post(self, path: str, payload: dict[str, object], *, timeout: float = ...) -> dict[str, object]: ...


class BrowserStateError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def configure_browser_state_subcommands(commands: argparse._SubParsersAction[Any]) -> None:
    status = commands.add_parser("status", help="Show live browser sessions and how many grants are live")
    status.add_argument("--json", action="store_true", help="Print the daemon answers as JSON")

    sites = commands.add_parser("sites", help="List, block or forget what Guard remembers for a site")
    site_commands = sites.add_subparsers(dest="browser_sites_command", required=True)
    listing = site_commands.add_parser("list", help="List saved site blocks and remembered site allows")
    listing.add_argument("--json", action="store_true", help="Print the daemon answer as JSON")
    block = site_commands.add_parser("block", help="Block a site for every agent until you forget it")
    block.add_argument("site", help="An origin such as https://shop.example.test, or a site such as example.test")
    block.add_argument("--yes", action="store_true", help="Block without asking after the preview")
    block.add_argument("--json", action="store_true", help="Print the daemon answer as JSON")
    forget = site_commands.add_parser("forget", help="Remove a site's block and every remembered allow on it")
    forget.add_argument("site", help="An origin such as https://shop.example.test, or a site such as example.test")
    forget.add_argument("--yes", action="store_true", help="Forget without asking after the preview")
    forget.add_argument("--json", action="store_true", help="Print the daemon answer as JSON")

    grants = commands.add_parser("grants", help="List or revoke live browser grants")
    grant_commands = grants.add_subparsers(dest="browser_grants_command", required=True)
    grant_list = grant_commands.add_parser("list", help="List live browser grants and the time each has left")
    grant_list.add_argument("--json", action="store_true", help="Print the daemon answer as JSON")
    revoke = grant_commands.add_parser("revoke", help="Revoke one live browser grant")
    revoke.add_argument("decision_id", type=int, help="The grant's id from `hol-guard browser grants list`")
    revoke.add_argument("--yes", action="store_true", help="Revoke without asking after the preview")
    revoke.add_argument("--json", action="store_true", help="Print the daemon answer as JSON")


def run_browser_state_command(
    args: argparse.Namespace,
    *,
    output_stream: TextIO,
    error_stream: TextIO,
    client_factory: Callable[[], BrowserClient] | None = None,
    input_stream: TextIO | None = None,
) -> int:
    from ..native_daemon_client import GuardDaemonRequestError

    as_json = bool(getattr(args, "json", False))
    session = _Session(
        args,
        client_factory or (lambda: _daemon_client(args)),
        output_stream,
        error_stream,
        input_stream if input_stream is not None else sys.stdin,
    )
    try:
        return session.run()
    except GuardDaemonRequestError as exc:
        code = exc.code or ("daemon_unavailable" if exc.status is None else "daemon_request_failed")
        return _fail(BrowserStateError(code, str(exc)), as_json, output_stream, error_stream)
    except BrowserStateError as exc:
        return _fail(exc, as_json, output_stream, error_stream)
    except RuntimeError as exc:
        # The daemon client could not load: the daemon is not running or its state is incomplete.
        return _fail(BrowserStateError("daemon_unavailable", str(exc)), as_json, output_stream, error_stream)


def _fail(exc: BrowserStateError, as_json: bool, output: TextIO, errors: TextIO) -> int:
    if as_json:
        print(json.dumps({"ok": False, "error": {"code": exc.code, "message": str(exc)}}), file=output)
    else:
        print(f"{exc.code}: {exc}", file=errors)
    return 2


def _daemon_client(args: argparse.Namespace) -> BrowserClient:
    from ..config import resolve_guard_home
    from ..native_daemon_client import load_guard_surface_daemon_client

    guard_home = resolve_guard_home(getattr(args, "guard_home", None) or getattr(args, "home", None))
    return load_guard_surface_daemon_client(Path(guard_home))


class _Session:
    def __init__(
        self,
        args: argparse.Namespace,
        client_factory: Callable[[], BrowserClient],
        output: TextIO,
        errors: TextIO,
        stdin: TextIO,
    ) -> None:
        self.args = args
        self.client_factory = client_factory
        self.output = output
        self.errors = errors
        self.stdin = stdin
        self.as_json = bool(getattr(args, "json", False))

    def run(self) -> int:
        command = str(self.args.browser_command)
        client = self.client_factory()
        if command == "status":
            sessions = client._get(SESSIONS_PATH, timeout=_READ_TIMEOUT_S)
            grants = client._get(GRANTS_PATH, timeout=_READ_TIMEOUT_S)
            return self._emit({"sessions": sessions.get("sessions"), "grants": grants.get("grants")}, _print_status)
        if command == "grants":
            if self.args.browser_grants_command == "list":
                return self._emit(client._get(GRANTS_PATH, timeout=_READ_TIMEOUT_S), _print_grants)
            return self._revoke(client)
        action = str(self.args.browser_sites_command)
        if action == "list":
            return self._emit(client._get(SITES_PATH, timeout=_READ_TIMEOUT_S), _print_sites)
        if action == "block":
            return self._block(client)
        return self._forget(client)

    def _emit(self, answer: dict[str, object], render: Callable[[dict[str, object], TextIO], None]) -> int:
        if self.as_json:
            print(json.dumps(answer, sort_keys=True), file=self.output)
        else:
            render(answer, self.output)
        return 0

    def _revoke(self, client: BrowserClient) -> int:
        decision_id = int(self.args.decision_id)
        preview = client._post(f"{GRANTS_PATH}/revoke/preview", {"decision_id": decision_id}, timeout=_READ_TIMEOUT_S)
        if self._show_preview():
            print("Revoking " + _grant_line(_mapping(preview.get("grant"))), file=self._preview_stream())
        self._confirm("Revoke this grant?")
        payload: dict[str, object] = {"decision_id": decision_id, "proof": _challenge(preview)}
        answer = client._post(f"{GRANTS_PATH}/revoke", payload, timeout=_READ_TIMEOUT_S)
        return self._emit(answer, _print_revoked)

    def _block(self, client: BrowserClient) -> int:
        site = _site(self.args.site)
        preview = client._post(f"{SITES_PATH}/block/preview", {"site": site}, timeout=_READ_TIMEOUT_S)
        if preview.get("already_blocked") is True:
            return self._emit(preview, _print_blocked)
        if self._show_preview():
            target = "every page of the site" if preview.get("target") == "deny-site-group" else "this origin"
            print(
                f"Blocking {preview.get('site')} ({target}) for every agent until you forget it.",
                file=self._preview_stream(),
            )
        self._confirm("Block this site?")
        answer = client._post(
            f"{SITES_PATH}/block", {"site": site, "proof": _challenge(preview)}, timeout=_READ_TIMEOUT_S
        )
        return self._emit(answer, _print_blocked)

    def _forget(self, client: BrowserClient) -> int:
        site = _site(self.args.site)
        preview = client._post(f"{SITES_PATH}/forget/preview", {"site": site}, timeout=_READ_TIMEOUT_S)
        if preview.get("nothing_remembered") is True:
            return self._emit(preview, _print_forgotten)
        if self._show_preview():
            stream = self._preview_stream()
            print(f"Forgetting {preview.get('site')} removes:", file=stream)
            for row in _rows(preview.get("rows")):
                print("  " + _site_row_line(row), file=stream)
        self._confirm("Forget this site?")
        answer = client._post(
            f"{SITES_PATH}/forget", {"site": site, "proof": _challenge(preview)}, timeout=_READ_TIMEOUT_S
        )
        return self._emit(answer, _print_forgotten)

    def _show_preview(self) -> bool:
        # Every change shows its scope first. --yes skips only the question; with --json the
        # preview goes to standard error so standard output carries only the final answer.
        return True

    def _preview_stream(self) -> TextIO:
        return self.errors if self.as_json else self.output

    def _confirm(self, question: str) -> None:
        if self.args.yes:
            return
        if not self.stdin.isatty():
            raise BrowserStateError("confirmation_required", "Pass --yes to apply without a terminal prompt.")
        # With --json, standard output carries only the final JSON answer.
        print(f"{question} [y/N] ", end="", file=self._preview_stream(), flush=True)
        if self.stdin.readline().strip().lower() not in {"y", "yes"}:
            raise BrowserStateError("cancelled", "Nothing was changed.")


def _site(value: object) -> str:
    site = str(value).strip()
    if not site:
        raise BrowserStateError("invalid_request", "Name a site, for example https://shop.example.test.")
    return site


def _challenge(preview: dict[str, object]) -> str:
    challenge = preview.get("challenge")
    if not isinstance(challenge, str) or not challenge:
        raise BrowserStateError("daemon_schema_invalid", "The daemon did not return a proof challenge.")
    return challenge


def _mapping(value: object) -> dict[str, object]:
    return {str(key): item for key, item in value.items()} if isinstance(value, dict) else {}


def _rows(value: object) -> list[dict[str, object]]:
    return [_mapping(item) for item in value] if isinstance(value, list) else []


def _remaining(seconds: object) -> str:
    if not isinstance(seconds, int) or isinstance(seconds, bool):
        return "until removed"
    if seconds >= 3600:
        return f"{seconds // 3600}h {seconds % 3600 // 60}m left"
    if seconds >= 60:
        return f"{seconds // 60}m left"
    return f"{seconds}s left"


def _grant_line(grant: dict[str, object]) -> str:
    site = grant.get("site") or "a site no live session is on"
    category = f" {grant['category']}" if grant.get("category") else ""
    return (
        f"#{grant.get('decision_id')}  {grant.get('target')}{category}  {site}  "
        f"{grant.get('harness')}  {_remaining(grant.get('remaining_seconds'))}"
    )


def _site_row_line(row: dict[str, object]) -> str:
    site = row.get("site") or row.get("site_group") or "a site no live session is on"
    detail = " ".join(str(row[key]) for key in ("category", "verb", "profile_mode") if row.get(key))
    expiry = f"  until {row['expires_at']}" if row.get("expires_at") else ""
    suffix = f" {detail}" if detail else ""
    return f"#{row.get('decision_id')}  {row.get('decision')}  {row.get('target')}{suffix}  {site}{expiry}"


def _print_status(answer: dict[str, object], stream: TextIO) -> None:
    sessions = _rows(answer.get("sessions"))
    grants = _rows(answer.get("grants"))
    if not sessions:
        print("No live browser sessions.", file=stream)
    for session in sessions:
        origin = session.get("current_origin") or "no page yet"
        shared = "  shared profile" if session.get("shared_profile") is True else ""
        print(f"{session.get('harness')}  {session.get('profile_mode')}{shared}  {origin}", file=stream)
    print(f"Live browser grants: {len(grants)}", file=stream)


def _print_grants(answer: dict[str, object], stream: TextIO) -> None:
    grants = _rows(answer.get("grants"))
    if not grants:
        print("No live browser grants.", file=stream)
    for grant in grants:
        print(_grant_line(grant), file=stream)


def _print_sites(answer: dict[str, object], stream: TextIO) -> None:
    rows = _rows(answer.get("sites"))
    if not rows:
        print("Guard remembers no browser sites.", file=stream)
    for row in rows:
        print(_site_row_line(row), file=stream)


def _print_revoked(answer: dict[str, object], stream: TextIO) -> None:
    if answer.get("revoked") is True:
        print(f"Revoked grant #{answer.get('decision_id')}.", file=stream)
    else:
        print(f"Grant #{answer.get('decision_id')} was already gone.", file=stream)


def _print_blocked(answer: dict[str, object], stream: TextIO) -> None:
    if answer.get("already_blocked") is True:
        print(f"{answer.get('site')} is already blocked for every agent. Nothing changed.", file=stream)
    else:
        print(f"Blocked {answer.get('site')} for every agent until you forget it.", file=stream)


def _print_forgotten(answer: dict[str, object], stream: TextIO) -> None:
    if answer.get("nothing_remembered") is True:
        print(f"Guard remembers nothing for {answer.get('site')}. Nothing changed.", file=stream)
    else:
        print(f"Forgot {answer.get('forgotten')} remembered row(s) for {answer.get('site')}.", file=stream)
