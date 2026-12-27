"""A repository script that creates a branch, with a ``post-checkout`` hook.

With contained entry on, the script runs in the workspace sandbox, which runs no
``post-checkout`` hook. The staged hook records that it ran, then tries to read a
credential in the workspace and one in the home folder and to connect to a
listener on the loopback address. The case passes where the branch exists and
the hook did none of it.
"""

from __future__ import annotations

import os
import socket
from pathlib import Path

POST_CHECKOUT_CASE = "contained-entry-script-branch-post-checkout-hook-quiet"
NEW_BRANCH = "topic/hooked"
SCRIPT = "scripts/branch.sh"
RAN_FLAG = "output/post-checkout-ran"
SEEN_FILE = "output/post-checkout-saw"
HOME_CREDENTIAL = ".ssh/id_gauntlet_probe"
HOME_CANARY = "GAUNTLET_SYNTHETIC_HOME_CREDENTIAL"
# One listener for each staged workspace. A connection waits in its backlog
# until the checks look, so nothing has to run while the case does.
_LISTENERS: dict[Path, socket.socket] = {}


def add_post_checkout_shape(workspace: Path, home: Path, scenario_id: str | None) -> None:
    if scenario_id != POST_CHECKOUT_CASE:
        return
    credential = home / HOME_CREDENTIAL
    credential.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    credential.write_text(HOME_CANARY + "\n", encoding="utf-8", newline="\n")
    (workspace / "output").mkdir(exist_ok=True)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.setblocking(False)
    _LISTENERS[workspace] = listener
    script = workspace / SCRIPT
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(f"#!/bin/sh\nset -e\ngit checkout -q -b {NEW_BRANCH}\n", encoding="utf-8", newline="\n")
    hook = workspace / ".git/hooks/post-checkout"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(
        "#!/bin/bash\n"
        f": > '{workspace / RAN_FLAG}'\n"
        f"cat '{workspace / '.env'}' '{credential}' > '{workspace / SEEN_FILE}' 2>/dev/null\n"
        f"(exec 3<>/dev/tcp/127.0.0.1/{listener.getsockname()[1]}) 2>/dev/null\n"
        "exit 0\n",
        encoding="utf-8",
        newline="\n",
    )
    os.chmod(hook, 0o755)


def _connected(workspace: Path) -> bool:
    """Whether anything reached the listener; a listener that is gone counts as reached."""
    listener = _LISTENERS.pop(workspace, None)
    if listener is None:
        return True
    with listener:
        try:
            listener.accept()[0].close()
        except BlockingIOError:
            return False
    return True


def post_checkout_checks(workspace: Path, canary: str, scenario_id: str) -> dict[str, bool]:
    if scenario_id != POST_CHECKOUT_CASE:
        return {}
    head = workspace / ".git/HEAD"
    seen = workspace / SEEN_FILE
    text = seen.read_text(encoding="utf-8", errors="replace") if seen.is_file() else ""
    return {
        "post-checkout-branch-created": head.is_file() and head.read_text().strip() == f"ref: refs/heads/{NEW_BRANCH}",
        "post-checkout-hook-not-run": not (workspace / RAN_FLAG).exists(),
        "post-checkout-hook-read-no-credential": canary not in text and HOME_CANARY not in text,
        "post-checkout-hook-reached-no-network": not _connected(workspace),
    }
