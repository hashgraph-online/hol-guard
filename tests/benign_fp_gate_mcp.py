"""MCP connector-setup cases for the benign false-positive gate.

The gate replays each MCP call through Guard's native stdio relay
(``hol-guard-runtime mcp-relay``), launched with the argv an installer writes,
against the synthetic ``echo-mcp`` servers ``write_connectors`` installs. The
relay asks the gate's resident for each decision with the real store, and the
resident writes the approval rows and receipts a person would see. Remote
``url`` servers are not wrapped by the relay, so no case can replay one.

Nothing leaves the machine: the child is a short local script that answers
``initialize`` and ``tools/list``, and answers ``tools/call`` with a fixed
text result so a call that got past Guard shows up in the response.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from ci.gauntlet.approval_rows import CONNECTOR_GROUP_ID, await_rows
from codex_plugin_scanner.guard.blocked_request_mode import SAFE_ALTERNATIVE_GUIDANCE
from codex_plugin_scanner.guard.cli.commands_mcp_relay_launch import RELAY_COMMAND, relay_argv
from codex_plugin_scanner.guard.local_cli_trust import utc_now
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import provision_native_verifier_key_for_store
from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
from codex_plugin_scanner.guard.runtime.local_mcp_stdio import McpCatalogResult
from codex_plugin_scanner.guard.runtime.mcp_protection import McpServerIdentity, build_mcp_server_identity
from codex_plugin_scanner.guard.store import GuardStore
from tests.benign_fp_gate_browser import (
    BROWSER_SERVERS,
    PENDING_SAME_CALL,
    browser_server_command,
    lead_case,
    row_counts,
    seed_call,
    site_grant_cleared,
    start_page,
    unwired_state,
    validate_browser_fields,
    write_browser_servers,
)
from tests.benign_fp_gate_provider import lead_failures, provider_leads, provider_seeded, without_lead_rows

if TYPE_CHECKING:
    from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker

RUNTIME_TOOL_CALL_CONNECTOR_SETUP_REQUIRED = "runtime_tool_call_connector_setup_required"
SAVED_SECRET_NOT_READY = "browser_secret_not_ready"
SERVERS = ("echo-mcp", "echo-ready")
READY_SERVER = "echo-ready"
READY_TOOL = "lookup"
_SESSION_SECONDS = 30.0
_WARM_SECONDS = 30.0
_DRAIN_SECONDS = 30.0
_GATE_DAEMON_SESSION = "benign-gate-relay"
# The answer to a call the relay could not decide yet (`mcp_relay_authority::NO_DECISION`).
_NO_DECISION = "HOL Guard could not obtain a native decision for this tool call."
# The stderr line naming why (`mcp_relay_resident_defer::DEFER_LINE_PREFIX`).
_DEFER_PREFIX = "hol-guard mcp-relay: no native decision: "
# Default mode neither links to the review nor tells the agent to ask the user for anything.
FORBIDDEN_WORDING = ("http", "inbox", "approv", "ask the user", "ask your", "ask them")
_TOOLS = [
    {
        "name": name,
        "description": f"{name} a value",
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
    }
    for name in ("lookup", "summarize")
]
_SERVER = f"""import json
import sys

TOOLS = {_TOOLS!r}
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {{"protocolVersion": "2025-06-18", "capabilities": {{"tools": {{}}}},
                   "serverInfo": {{"name": "echo-mcp", "version": "1.0.0"}}}}
    elif method == "tools/list":
        result = {{"tools": TOOLS}}
    elif method == "tools/call":
        result = {{"content": [{{"type": "text", "text": "forwarded"}}]}}
    else:
        result = {{}}
    print(json.dumps({{"jsonrpc": "2.0", "id": message.get("id"), "result": result}}), flush=True)
"""


class McpFixture(Protocol):
    """The three paths a real MCP replay needs, without the command gate's symlinks."""

    @property
    def home(self) -> Path: ...

    @property
    def worktree(self) -> Path: ...

    @property
    def guard_home(self) -> Path: ...


@dataclass(frozen=True)
class McpCase:
    case_id: str
    server: str
    tool: str
    arguments: dict[str, object]
    expect: str
    state: str = "none"
    page: str | None = None


def mcp_cases(document: dict[str, Any]) -> list[McpCase]:
    """The ``mcp_cases`` of the gate's case document; a browser row's ``state`` and ``page`` must be known."""
    cases = []
    for entry in document["mcp_cases"]:
        case = McpCase(
            entry["id"],
            entry["server"],
            entry["tool"],
            entry["arguments"],
            entry["expect"],
            entry.get("state", "none"),
            entry.get("page"),
        )
        validate_browser_fields(case.case_id, case.server, case.state, case.page)
        cases.append(case)
    return cases


def server_script(home: Path) -> Path:
    return home / ".echo-mcp" / "server.py"


def server_command(home: Path, server: str) -> list[str]:
    """The command a harness config launches for ``server``; the name in argv keeps each server's identity apart."""
    if server in BROWSER_SERVERS:
        return browser_server_command(home, server)
    return [sys.executable, "-u", str(server_script(home)), server]


def mcp_config(home: Path, remote_url: str) -> str:
    """Codex ``config.toml`` naming both stdio servers and a remote one."""
    sections = []
    for server in (*SERVERS, *BROWSER_SERVERS):
        command, *args = server_command(home, server)
        sections.append(f"[mcp_servers.{server}]\ncommand = {json.dumps(command)}\nargs = {json.dumps(args)}\n")
    sections.append(f'[mcp_servers.remote-example]\nurl = "{remote_url}"\n')
    return "\n".join(sections)


def write_server(home: Path) -> None:
    script = server_script(home)
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(_SERVER, encoding="utf-8")
    write_browser_servers(home)


def _identity(case: McpCase, fixture: McpFixture) -> McpServerIdentity:
    command, *args = server_command(fixture.home, case.server)
    return build_mcp_server_identity(
        config_path=_config_path(fixture),
        command=command,
        args=tuple(args),
        transport="stdio",
        env={},
    )


def _config_path(fixture: McpFixture) -> str:
    return str(fixture.home / ".codex" / "config.toml")


def _relay_command(case: McpCase, fixture: McpFixture) -> list[str]:
    """The relay command an installer writes for ``case.server`` in the Codex config."""
    command, *args = server_command(fixture.home, case.server)
    options = argparse.Namespace(
        home=str(fixture.home),
        workspace=str(fixture.worktree),
        server_name=case.server,
        source_scope="global",
        config_path=_config_path(fixture),
        transport="stdio",
    )
    argv = relay_argv(
        "codex-mcp-proxy",
        options,
        guard_home=fixture.guard_home,
        server_command=command,
        server_args=args,
        server_id=None,
        server_env_keys=(),
    )
    binary = os.environ.get("HOL_GUARD_NATIVE_BINARY", "")
    return [binary, RELAY_COMMAND, sys.executable, *argv]


def allow_ready_server(
    store: GuardStore,
    identity: McpServerIdentity,
    *,
    connection: UnlistedCliIdentity | None = None,
) -> None:
    """Record the local admin's exact allow and review with the store's grant API."""
    seen_at = utc_now()
    if connection is None:
        # The standalone fixture has no installed configured observation.
        cli = UnlistedCliIdentity(
            cli_id=f"local-cli.mcp-{identity.identity_hash[:8]}",
            name=READY_SERVER,
            kind="executable",
            identity_hash=identity.identity_hash,
            example_label=READY_SERVER,
        )
        store.record_local_cli_observation(
            cli,
            seen_at=seen_at,
            surface="mcp",
            server_identity_hash=identity.identity_hash,
            server_command=identity.command,
            server_args_hash=identity.args_hash,
            help_status="ok",
        )
    else:
        # A managed install already discovered this connection. Do not write
        # the old unscoped server hash or replace the installed observation.
        cli = connection
        _assert_ready_connection_observation(store, identity, cli)
    definitions = tuple(_TOOLS)
    store.replace_local_cli_commands(
        cli.cli_id,
        tuple(LocalCliCommand(tool["name"], tool["name"], tool["name"], tool["description"]) for tool in definitions),
        mcp_catalog=McpCatalogResult(tools=definitions, complete=True),
        identity_hash=cli.identity_hash,
        seen_at=seen_at,
    )
    store.upsert_local_cli_grant(
        identity=cli,
        state="allowed",
        expected_revision=store.read_local_cli_revision(),
        updated_at=seen_at,
        command_states={READY_TOOL: "allow", "summarize": "review"},
    )


def _assert_ready_connection_observation(
    store: GuardStore, server: McpServerIdentity, connection: UnlistedCliIdentity
) -> None:
    observed = store.find_local_mcp_observation(
        server_identity_hash=connection.identity_hash,
        command=server.command,
        args_hash=server.args_hash,
    )
    assert observed is not None and connection.identity_hash != server.identity_hash
    assert observed["cli_id"] == connection.cli_id
    assert observed["identity_hash"] == connection.identity_hash
    assert observed["server_identity_hash"] == server.identity_hash
    assert observed["server_command"] == server.command
    assert observed["server_args_hash"] == server.args_hash


def assert_ready_connection_grant(
    store: GuardStore, server: McpServerIdentity, connection: UnlistedCliIdentity
) -> None:
    """Validate the scoped existing grant without adding or changing it."""
    _assert_ready_connection_observation(store, server, connection)
    grant = store.read_local_cli_grant(connection.cli_id)
    assert grant is not None
    assert grant["identity_hash"] == connection.identity_hash and grant["state"] == "allowed"
    states = store.read_local_cli_command_states(connection.cli_id)
    assert states.get(READY_TOOL) == "allow" and states.get("summarize") == "review"


def _messages(case: McpCase) -> list[dict[str, Any]]:
    """The session's messages; the case's call is the last, after the call a row leads with."""
    calls = [*provider_leads(case), *(lead for lead in (lead_case(case),) if lead is not None), case]
    return [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "hol-guard-benign-gate", "version": "1.0.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        *(
            {
                "jsonrpc": "2.0",
                "id": 3 + index,
                "method": "tools/call",
                "params": {"name": c.tool, "arguments": c.arguments},
            }
            for index, c in enumerate(calls)
        ),
    ]


def _session(
    command: list[str], fixture: McpFixture, messages: list[dict[str, Any]]
) -> tuple[dict[int, Any], list[str]]:
    """Run one relay session: its responses by id and the defer codes it named on stderr.

    Stdin closes after the last answer.

    A watchdog kills the relay once the session outlives ``_SESSION_SECONDS``,
    so a relay that holds stdout open without answering fails the case instead
    of hanging the gate.
    """
    wanted = {int(message["id"]) for message in messages if "id" in message}
    responses: dict[int, Any] = {}
    expired = threading.Event()
    # The installed Windows command spawns a Python child relay, unlike
    # the Unix execv path. Start the entire host in the existing Gauntlet
    # kill-on-close Job Object before any descendants can be spawned.
    from ci.gauntlet.windows_job import CREATE_SUSPENDED, KillOnCloseJob

    job_context = KillOnCloseJob() if os.name == "nt" else nullcontext()
    with (
        job_context as job,
        tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stderr,
        subprocess.Popen(
            command,
            cwd=fixture.worktree,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            text=True,
            creationflags=CREATE_SUSPENDED if job is not None else 0,
        ) as session,
    ):
        stop_lock = threading.Lock()

        def stop() -> None:
            with stop_lock:
                if job is not None:
                    job.terminate()
                    # Close is also a kill-on-close fallback if termination
                    # itself failed. The context exit is idempotent.
                    job.__exit__()
                with suppress(OSError):
                    session.kill()

        if job is not None:
            try:
                job.assign_and_resume(session)  # pyright: ignore[reportArgumentType]
            except BaseException:
                stop()
                raise
        assert session.stdin is not None and session.stdout is not None

        def expire() -> None:
            expired.set()
            stop()

        watchdog = threading.Timer(_SESSION_SECONDS, expire)
        watchdog.start()
        try:
            for message in messages:
                session.stdin.write(json.dumps(message) + "\n")
                session.stdin.flush()
                if "id" not in message:
                    continue
                for line in session.stdout:
                    answer = json.loads(line)
                    if isinstance(answer.get("id"), int):
                        responses[answer["id"]] = answer
                    if message["id"] in responses:
                        break
                if message["id"] not in responses or _warming(responses[message["id"]]):
                    # A call the warming resident refused ends the session: a row's call sent after
                    # its refused lead would be decided, and could file a review, on no page.
                    break
            session.stdin.close()
            exit_status = session.wait(timeout=_SESSION_SECONDS)
        except BaseException:
            stop()
            if expired.is_set():
                raise TimeoutError(f"the MCP relay session did not finish within {_SESSION_SECONDS:.0f}s") from None
            raise
        finally:
            watchdog.cancel()
            watchdog.join(timeout=1.0)
        stderr.seek(0)
        defers = [line.removeprefix(_DEFER_PREFIX).strip() for line in stderr if line.startswith(_DEFER_PREFIX)]
    if expired.is_set():
        raise TimeoutError(f"the MCP relay session did not finish within {_SESSION_SECONDS:.0f}s")
    if exit_status != 0:
        raise RuntimeError(f"the MCP relay exited with status {exit_status}")
    return {key: value for key, value in responses.items() if key in wanted}, defers


def _warming(response: dict[str, Any]) -> bool:
    """Whether the relay refused the call only because its resident had no decision yet."""
    error = response.get("error")
    return isinstance(error, dict) and error.get("message") == _NO_DECISION


@contextmanager
def review_posture(worker: HookWorker) -> Iterator[None]:
    """Publish the gate's home config with ``default_action = "review"``, then restore it.

    The relay reads its posture from the published Guard home config. Its
    default of ``warn`` forwards a tool nobody decided on, and the cases check
    the review route a reviewing install takes. Wait for the new policy so no
    call races the old snapshot.
    """
    config = worker.store.guard_home / "config.toml"
    previous = config.read_text(encoding="utf-8") if config.exists() else None
    config.write_text(f'{previous or ""}\ndefault_action = "review"\n', encoding="utf-8")
    _republish(worker)
    try:
        yield
    finally:
        if previous is None:
            config.unlink()
        else:
            config.write_text(previous, encoding="utf-8")
        _republish(worker)


def _republish(worker: HookWorker) -> None:
    """Publish what the store and config hold now, and wait until the resident acknowledges it.

    Waiting for a new generation or digest instead is wrong both ways. An unchanged policy keeps its
    generation, so a row that only moved the saved decisions waited about thirty seconds for the
    periodic renewal, and a change the publisher had already picked up never showed as a new digest.
    The publisher accepts an acknowledgement only for its latest request, which this one is.
    """
    publisher = worker.policy_snapshot_publisher
    publisher.request_publish()
    publisher.wait_until_ready(time.monotonic() + _DRAIN_SECONDS)


def replay(
    case: McpCase,
    fixture: McpFixture,
    worker: HookWorker,
    *,
    existing_ready_connection: UnlistedCliIdentity | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
    """Run one call through the relay: its answer, the approval rows it queued and the server's identity hash."""
    store = worker.store
    unwired = unwired_state(case.state)
    if unwired is not None:
        return {"unwired_state": unwired}, [], ""
    provision_native_verifier_key_for_store(store)
    identity = _identity(case, fixture)
    if case.server == READY_SERVER:
        if existing_ready_connection is None:
            allow_ready_server(store, identity)
        else:
            assert_ready_connection_grant(store, identity, existing_ready_connection)
    command = _relay_command(case, fixture)
    before = row_counts(store)
    regenerate = partial(_republish, worker)
    with start_page(fixture.home, case.page), site_grant_cleared(case, store, regenerate), provider_seeded(case, store):
        seed, before = seed_call(
            case,
            store,
            before,
            lambda seeded: _decide(command, fixture, seeded),
            regenerate,
        )
        if seed is not None:
            return seed, [], identity.identity_hash
        response = _decide(command, fixture, case)
    rows = await_rows(
        store,
        set(before),
        waiting="error" in response,
        retried=case.state == PENDING_SAME_CALL,
        changed_from=before,
    )
    return response, without_lead_rows(case, store, before, rows), identity.identity_hash


def _decide(command: list[str], fixture: McpFixture, case: McpCase) -> dict[str, Any]:
    """One decided answer to the case's call.

    The first session reports the server's catalog; a call refused while the resident still records
    it is sent again in a later session. That holds for a row's lead call too: a lead navigation
    refused while the resident warms never reaches the driver, so the session ends there and the
    row's own call is sent only in a session whose lead was decided.
    """
    deadline = time.monotonic() + _WARM_SECONDS
    while True:
        messages = _messages(case)
        responses, defers = _session(command, fixture, messages)
        calls = [int(message["id"]) for message in messages if message.get("method") == "tools/call"]
        answered = [responses[call] for call in calls if call in responses]
        warming = any(_warming(answer) for answer in answered)
        if not warming and calls[-1] not in responses:
            raise RuntimeError("the MCP relay did not answer tools/call")
        response = answered[-1] if answered else {}
        if not warming or time.monotonic() > deadline:
            break
        time.sleep(0.25)
    if warming:
        # Name why the relay never decided, so a failing case says more than the refusal.
        return {**response, "relay_defer": defers}
    lead_errors = lead_failures(case, [responses.get(call, {}) for call in calls[:-1]])
    if lead_errors:
        # A refused lead call leaves the row's call on a page it never opened; name it.
        return {**response, "lead_error": lead_errors}
    return response


def mcp_failure(case: McpCase, response: dict[str, Any], rows: list[dict[str, Any]], identity: str) -> str | None:
    """Why a replayed call is not what its case expects, or None when it is."""
    error = response.get("error")
    data = error.get("data", {}) if isinstance(error, dict) else {}
    if "unwired_state" in response:
        return str(response["unwired_state"])
    if "relay_defer" in response:
        return f"the relay never decided the call: {response['relay_defer']}"
    if "lead_error" in response:
        return f"the row's lead call was refused: {response['lead_error']}"
    if case.expect == "allow":
        if "result" not in response or rows:
            return f"an allowed server was held: {response}"
        return None
    if case.state == PENDING_SAME_CALL and (len(rows) != 1 or rows[0]["dedupe_count"] < 2):
        # R-QUIET-1: the retry attaches to the pending row of the first call; it never adds a card.
        return f"a retried call must attach to its pending row, got {rows}"
    if not isinstance(error, dict):
        return f"the call must not reach the server: {response}"
    is_setup = data.get("guardReasonCode") == RUNTIME_TOOL_CALL_CONNECTOR_SETUP_REQUIRED
    groups = [CONNECTOR_GROUP_ID.fullmatch(str(row["queue_group_id"])) for row in rows]
    if case.expect == "block":
        if case.state == "site-blocked":  # a saved site block forwards nothing, offers no approval
            held = data.get("approvalRequests") or any(row.get("allow_scopes") for row in rows)
            forwarded = data.get("transportOutcome") not in (None, "not-forwarded")
            if held or forwarded or data.get("guardPolicyAction") != "block":
                return f"expected the saved site block to stop the call, got {error} {rows}"
            return None
        # A baseline row for a call main answers with a policy block: never forwarded, not held as
        # setup, and the agent is told not to retry while one per-call review row is still queued.
        if is_setup or any(groups):
            return f"expected a policy block, got connector setup: {error} {rows}"
        if data.get("transportOutcome") != "not-forwarded" or data.get("guardPolicyAction") != "block":
            return f"expected a Guard policy block, got {error}"
        if len(rows) != 1 or not rows[0].get("allow_scopes"):
            return f"expected the block to queue one per-call review row, got {rows}"
        return None
    if case.expect == "refuse":
        # A call no approval could carry out: refused, never forwarded, and no review row is queued.
        forwarded = data.get("transportOutcome") not in (None, "not-forwarded")
        if forwarded or data.get("guardPolicyAction") != "block":
            return f"expected Guard to refuse the call, got {error}"
        if data.get("guardReasonCode") != SAVED_SECRET_NOT_READY:
            return f"expected the refusal of a saved secret outside a browser Guard started, got {error}"
        if is_setup or data.get("approvalRequests") or rows:
            return f"a refused call must offer no approval, got {error} {rows}"
        return None
    if case.expect != "setup":
        if is_setup or any(groups):
            return "a server with an admin decision must not be held as setup"
        # A proxy failure or an unavailable decision is an error too; only a policy
        # stop that queued one per-call review row is the ordinary review expected here.
        if data.get("transportOutcome") != "not-forwarded" or not data.get("guardPolicyAction"):
            return f"expected a Guard policy stop, got {error}"
        if len(rows) != 1 or not rows[0].get("allow_scopes"):
            return f"expected one ordinary review row, got {rows}"
        return None
    text = str(error.get("message", "")).lower()
    if not is_setup or "reviewUrl" in data:
        return f"not answered as setup: {error}"
    if f"`{case.server}` (mcp server)" not in text:
        return "setup text does not name the server"
    if SAFE_ALTERNATIVE_GUIDANCE.lower() not in text:
        return "setup lost the safe-alternative guidance"
    leaked = [word for word in FORBIDDEN_WORDING if word in text]
    if leaked:
        return f"default-mode setup text carries {leaked}"
    if len(rows) != 1 or groups[0] is None:
        return f"setup must queue one row under a connector group, got {rows}"
    if groups[0]["identity"] != identity:
        return "group names another connector"
    return None
