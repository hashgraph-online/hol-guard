"""What one native launcher said about its child before it stopped answering.

An announced launch writes one line before it starts the child and one naming
the child's process group after, so a launcher that has to be killed still
leaves enough to tell "nothing started" from "this group may still run".
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field

# Set on the launcher alone; its child's environment comes from the request. An
# earlier runtime ignores it, where it would refuse an unknown request field.
ANNOUNCE_VARIABLE = "HOL_GUARD_HOOK_LAUNCH_ANNOUNCE"
# Longer than any launch line, far shorter than an answer worth reading twice.
LAUNCH_LINE_LIMIT = 512


def launcher_identity(launcher: str | os.PathLike[str]) -> tuple[int, int, int, int] | None:
    """The exact file ``launcher`` names now, so an answer from it speaks for an earlier launch."""
    try:
        found = os.stat(launcher)
    except OSError:
        return None
    return found.st_dev, found.st_ino, found.st_size, found.st_mtime_ns


@dataclass(eq=False, slots=True)
class LaunchTrace:
    """One launch as its client saw it; read again until its child is accounted for."""

    windows_job: bool = False
    launcher: tuple[int, int, int, int] | None = None
    # An earlier runtime writes no launch lines, so its silence proves nothing.
    announces: bool = False
    process: subprocess.Popen[bytes] | None = field(default=None, repr=False)
    # The launcher leads a session of its own, which its child joined.
    leads_session: bool = False
    output_ended: bool = False
    starting: bool = False
    child_pid: int | None = None
    child_marker: str | None = None

    def take_line(self, line: bytes) -> bool:
        """Record ``line`` when it is a launch line; ``False`` for the answer itself."""
        if len(line) >= LAUNCH_LINE_LIMIT or not line.endswith(b"\n"):
            return False
        try:
            value = json.loads(line)
        except ValueError:
            return False
        stage = value.get("launch") if isinstance(value, dict) else None
        if stage == "starting":
            self.starting = True
            return True
        if stage != "started":
            return False
        self.starting = True
        pid, marker = value.get("pid"), value.get("marker")
        if type(pid) is int and pid > 1:
            self.child_pid = pid
            self.child_marker = marker if isinstance(marker, str) else None
        return True

    def child_ended(self) -> bool:
        """Whether the launcher's own exit already proves no child is left."""
        if self.process is None or self.process.poll() is None or not self.output_ended:
            return False
        # The launcher owned the Windows job, which ends its members with it.
        if self.starting:
            return self.windows_job and self.child_pid is not None
        return self.announces

    def lost_group(self) -> dict[str, object] | None:
        """The process group to stop, once the launcher that contained it is gone."""
        if self.windows_job or self.child_pid is None or self.process is None or self.process.poll() is None:
            return None
        return {"pid": self.child_pid, "marker": self.child_marker}

    def lost_session(self) -> dict[str, object] | None:
        """The session to look for the child in, once its launcher is gone and its lines are read."""
        if not self.leads_session or not self.output_ended or self.process is None or self.process.poll() is None:
            return None
        return {"id": self.process.pid, "group": self.child_pid}


__all__ = ["ANNOUNCE_VARIABLE", "LAUNCH_LINE_LIMIT", "LaunchTrace", "launcher_identity"]
