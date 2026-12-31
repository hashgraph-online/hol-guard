"""How long the browser checks wait for the agent's server, and how often they start it."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable

from bench_browser_relay import start
from warm_path_probes import _ProxySession

# Guard's relay may keep a call open while the person answers its card, and then gives the browser
# server its own time to answer. A call that is still open after this ends the check.
ANSWER_SECONDS = 180.0
# Guard's relay ends a server that is not up in 30 seconds. An agent's person then starts it again.
# No call is made before the server is up, so a new start changes nothing that the checks judge.
_STARTS = 3
# What ``hol-guard install`` says when one of its own processes did not answer in time. It stops
# safely then, and the person runs it again.
_BUSY = ("native_approval_gate_unavailable", "windows_user_profile_unavailable")
_BUSY_PAUSE_SECONDS = 5.0


def installed(install: Callable[[], object]) -> None:
    """Run the install again when Guard says it was too busy. Any other failure ends the check."""

    for left in reversed(range(_STARTS)):
        try:
            install()
            return
        except RuntimeError as error:
            if not left or not any(code in str(error) for code in _BUSY):
                raise
            print(f"Guard was too busy to install, {left} left", file=sys.stderr)
        time.sleep(_BUSY_PAUSE_SECONDS)


def started(open_session: Callable[[], _ProxySession]) -> _ProxySession:
    """A session whose server is up. A failed start is reported, and the last one ends the check."""

    for left in reversed(range(_STARTS)):
        session = open_session()
        try:
            start(session)
        except (OSError, RuntimeError, TimeoutError) as error:
            session.close()
            if not left:
                raise
            print(f"the browser server did not start, {left} left: {str(error)[:200]}", file=sys.stderr)
        else:
            return session
    raise AssertionError("unreachable")
