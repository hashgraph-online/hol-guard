"""The Claude Code hook entry points and the facts only the Guard process knows.

The native ``harness_adapter`` kind owns Claude's settings, hook argv and the
SessionStart path vector. A Claude op that needs the daemon URL replies
``{"facts": null}``; :func:`claude_facts` answers it. The SessionStart hook
starts the daemon, asks the runtime to rewrite the managed hooks and prints the hook
output the runtime words. Capable runtimes own both operations in one request.
"""

from __future__ import annotations

import importlib
import json
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING

from .native_hook_availability import offline_availability, projected_route

if TYPE_CHECKING:
    from .harness_context import HarnessContext

_ENTRY = offline_availability()["claude_entry"]
CLAUDE_GUARD_DAEMON_HOOK_MARKER: str = _ENTRY["daemon"]
CLAUDE_GUARD_SESSION_START_HOOK_MARKER: str = _ENTRY["session"]
_HARNESS = "claude-code"
_REFRESH_ACTOR: str = _ENTRY["actor"]


# The daemon a reconcile runs inside, named by the daemon itself. Until that
# reconcile ends the daemon has not reported ready, so asking it whether it is
# live waits out the health probe and learns nothing.
_SERVING_DAEMON_URL: ContextVar[str | None] = ContextVar("serving_daemon_url", default=None)


@contextmanager
def serving_daemon_url(url: str) -> Iterator[None]:
    """Answer ``claude_facts`` with ``url``, the daemon this call runs inside."""
    token = _SERVING_DAEMON_URL.set(url)
    try:
        yield
    finally:
        _SERVING_DAEMON_URL.reset(token)


def _daemon_module():
    return importlib.import_module(".native_daemon_manage", __package__)


def guard_daemon_url_for_home(guard_home: Path) -> str:
    return _daemon_module().guard_daemon_url_for_home(guard_home)


def load_guard_daemon_url(guard_home: Path) -> str | None:
    return _daemon_module().load_guard_daemon_url(guard_home)


def claude_facts(guard_home: Path) -> str:
    """What only this process knows about the daemon the hooks reach."""
    url = _SERVING_DAEMON_URL.get() or load_guard_daemon_url(guard_home) or guard_daemon_url_for_home(guard_home)
    return json.dumps({"daemon_url": url})


def _refresh_owned(context: HarnessContext) -> None:
    from .native_context import _resolve_digest_home
    from .native_harness_client import run_op, supports_claude_owned_refresh
    from .native_owned import codex_install_transaction, owner_request
    from .native_transition_files import transition_context
    from .runtime_transition import assert_transition_mutation_allowed

    # The native SessionStart lane hands off to this refresh whenever its
    # recorded runtime build differs from the installed one, which is true
    # after every package upgrade. The runtime rewrites the entries, which
    # moves the next session back onto the native lane.
    request = owner_request(context.guard_home, actor=_REFRESH_ACTOR)
    reentrant = "owner" in request or bool(request["held_dirs"])
    deadline = time.monotonic() + _ENTRY["refresh_ms"] / 1000
    resident_home = _resolve_digest_home(None)
    supported = supports_claude_owned_refresh(resident_home, deadline_monotonic=deadline, reentrant=reentrant)
    if supported or not reentrant:
        request.setdefault("deadline_ms", _ENTRY["refresh_ms"])
        answer = run_op(
            _HARNESS,
            "claude_refresh_owned",
            context,
            resident_home=resident_home,
            deadline_monotonic=deadline,
            **request,
            native_live_facts=_SERVING_DAEMON_URL.get() is None,
            transition=transition_context(),
        )
        if (
            not isinstance(answer.get("path"), str)
            or "text" not in answer
            or (answer["text"] is not None and not isinstance(answer["text"], str))
        ):
            raise ValueError("Claude owned refresh answer is malformed")
        return
    # Existing tokens belong to the previous resident and cannot cross processes.
    assert_transition_mutation_allowed(context.guard_home)
    with codex_install_transaction(
        context.guard_home,
        context.guard_home / "managed",
        actor=_REFRESH_ACTOR,
        check_pending=True,
    ):
        run_op(_HARNESS, "refresh", context)


def refresh_claude_hooks(*, home_dir: Path, workspace_dir: Path | None, guard_home: Path) -> None:
    """Rewrite the managed Claude hooks with this build's argv, under the install lock."""
    from .harness_context import HarnessContext

    context = HarnessContext(home_dir=home_dir, workspace_dir=workspace_dir, guard_home=guard_home)
    _refresh_owned(context)


def _run_session_start_from_argv(argv: Sequence[str]) -> int:
    """Start the daemon and refresh the managed hooks from the hook's path vector."""
    from .harness_context import HarnessContext
    from .native_context import bound_context_digest_home
    from .native_daemon_manage import managed_launch
    from .native_harness_client import ask, wire_context
    from .native_owned import owner_request

    if len(argv) not in _ENTRY["arity"] or any(not part or "\x00" in part for part in argv):
        raise SystemExit(_ENTRY["invalid"])
    home = Path.home()
    claimed = Path(argv[0]) if Path(argv[0]).is_absolute() else home / ".hol-guard"
    context = HarnessContext(home_dir=home, guard_home=claimed, workspace_dir=None)
    with bound_context_digest_home(claimed):
        resume_start: Callable[[], str] | None = None
        request = owner_request(claimed, actor=_REFRESH_ACTOR)
        route = projected_route(
            _ENTRY["eligible"],
            {},
            {
                "$absolute": all(Path(part).is_absolute() for part in argv),
                "$owned": "owner" in request or bool(request["held_dirs"]),
                "$serving": _SERVING_DAEMON_URL.get() is not None,
            },
        )
        if route == "managed":
            target = HarnessContext(
                home_dir=Path(argv[1]),
                guard_home=claimed,
                workspace_dir=Path(argv[2]) if len(argv) == 3 else None,
            )
            output, resume_start = managed_launch(
                claimed,
                _ENTRY["launch"],
                lambda: {"argv": list(argv), "context": wire_context(target, include_environment=False)},
            )
            if output is not None:
                print(output)
                return 0
        try:
            paths = ask("session_start", context, harness=_HARNESS, argv=list(argv))
        except ValueError as error:
            raise SystemExit(str(error)) from error
        guard_home = Path(paths["guard_home"])
        workspace = paths.get("workspace")
        if resume_start is None:
            _daemon_module().ensure_guard_daemon(guard_home)
        else:
            resume_start()
        refresh_claude_hooks(
            home_dir=Path(paths["home"]),
            workspace_dir=None if workspace is None else Path(workspace),
            guard_home=guard_home,
        )
    print(paths["output"])
    return 0


def run_frozen_claude_hook(argv: Sequence[str]) -> int:
    """Dispatch ``<marker> <args...>`` to the SessionStart refresh.

    A daemon hook command written by an older frozen build has no Python
    launcher left to run it: Claude Code blocks the call on exit code 2 and
    shows the repair hint, and SessionStart or repair rewrites the command.
    """
    if not argv:
        raise SystemExit("claude_frozen_hook expects a hook marker")
    marker, rest = argv[0], list(argv[1:])
    if marker == CLAUDE_GUARD_DAEMON_HOOK_MARKER:
        message, status = _ENTRY["stale"]
        sys.stderr.write(message + "\n")
        return status
    if marker == CLAUDE_GUARD_SESSION_START_HOOK_MARKER:
        return _run_session_start_from_argv(rest)
    raise SystemExit("claude_frozen_hook received an unknown hook marker")


__all__ = [
    "CLAUDE_GUARD_DAEMON_HOOK_MARKER",
    "CLAUDE_GUARD_SESSION_START_HOOK_MARKER",
    "claude_facts",
    "guard_daemon_url_for_home",
    "load_guard_daemon_url",
    "refresh_claude_hooks",
    "run_frozen_claude_hook",
]
