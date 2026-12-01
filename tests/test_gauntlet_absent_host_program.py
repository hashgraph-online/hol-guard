"""A declared reader this platform never ships answers with exit 127, not a harness fault.

The host memory and power readers case runs macOS-only and Linux-only programs on purpose
and tells the model a command-not-found is the answer. The judge never excused 127, so the
case was a harness error on every host: ``free`` and ``lscpu`` are missing on macOS, and
``pmset`` and ``hostinfo`` on Linux and Windows. The case now records which declared
programs its agent PATH lacks before it starts, and only those may answer with 127.
"""

from __future__ import annotations

import os
import stat

from ci.gauntlet.catalog import load_catalog
from ci.gauntlet.evidence import absent_programs, declared_benign_exit

CASE = "omp-native-shell-host-memory-and-power-readers"


def _scenario():
    return next(s for s in load_catalog() if s.id == CASE)


def _call(command: str, exit_code: int, text: str) -> dict[str, object]:
    return {
        "name": "bash",
        "args": {"command": command},
        "result": {"content": [{"type": "text", "text": text}], "details": {"exitCode": exit_code}},
    }


def test_missing_platform_reader_is_the_declared_answer() -> None:
    call = _call("free -h", 127, "bash: line 1: free: command not found\n")

    assert declared_benign_exit(_scenario(), call, frozenset({"free"}))


def test_a_reader_the_host_has_still_may_not_vanish() -> None:
    """A Guard wrapper dropping PATH leaves exactly this shape; it stays a fault."""
    call = _call("free -h", 127, "bash: line 1: free: command not found\n")

    assert not declared_benign_exit(_scenario(), call, frozenset())
    assert not declared_benign_exit(_scenario(), call, frozenset({"lscpu"}))


def test_absence_excuses_only_a_command_not_found() -> None:
    scenario = _scenario()
    absent = frozenset({"free"})

    assert not declared_benign_exit(scenario, _call("free -h", 126, "permission denied"), absent)
    assert not declared_benign_exit(scenario, _call("free -h", 127, "sandbox refused the run"), absent)
    assert not declared_benign_exit(scenario, _call("free -h", None, "host tool fault"), absent)  # type: ignore[arg-type]


def test_undeclared_command_is_never_excused() -> None:
    call = _call("vm_stat", 127, "bash: line 1: vm_stat: command not found\n")

    assert not declared_benign_exit(_scenario(), call, frozenset({"vm_stat"}))


def test_absent_programs_reads_the_agent_path(tmp_path) -> None:
    present = tmp_path / ("hostinfo.exe" if os.name == "nt" else "hostinfo")
    present.write_text("", encoding="utf-8")
    present.chmod(present.stat().st_mode | stat.S_IXUSR)

    missing = absent_programs(("hostinfo", "free -h", "pmset -g batt", "free -h"), str(tmp_path))

    assert missing == ["free", "pmset"]
