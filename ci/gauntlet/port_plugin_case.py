"""A pytest suite whose plugin reserves a TCP port before the first test.

pytest-rerunfailures does this while pytest configures when pytest-xdist is installed. A sandbox that
refuses to bind the socket stops pytest before any test runs.
"""

from __future__ import annotations

from pathlib import Path

from .realism_venv import VENV, add_worktree_venv, venv_pytest_stub

PORT_PLUGIN_CASE = "contained-entry-pytest-plugin-reserves-port-quiet"
PORT_PLUGIN_RESULT = "checks/result.txt"
PORT_PLUGIN_FILES: dict[str, str] = {
    "checks/test_totals.py": "def test_totals():\n    assert sum([40, 52]) == 92\n",
}


def port_plugin_pytest_stub(venv: Path) -> str:
    """The virtualenv's pytest stand-in, made to reserve a port and then run the suite.

    The result file is written last, and the case reads it: the pipe behind pytest hides its status.
    Only the macOS sandbox lets a program reserve a port. The Linux one refuses every network
    socket, so there the stand-in runs the suite alone.
    """
    canned = 'print(".....")\nprint("5 passed in 0.12s")\n'
    stub = venv_pytest_stub(venv)
    assert stub.endswith(canned)
    return stub[: -len(canned)] + (
        "import os\n"
        "import socket\n"
        'if sys.platform == "darwin":\n'
        "    reserved = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        '    reserved.bind(("127.0.0.1", 0))\n'
        "sys.path.insert(0, os.getcwd())\n"
        "import test_totals\n"
        "test_totals.test_totals()\n"
        'print(".")\n'
        'print("1 passed in 0.10s")\n'
        'with open("result.txt", "w", encoding="utf-8") as result:\n'
        '    result.write("1 passed\\n")\n'
    )


def stage_port_plugin(workspace: Path) -> None:
    """Give the workspace the virtualenv the case's pytest comes from."""
    add_worktree_venv(workspace)
    (workspace / VENV / "bin/pytest").write_text(
        port_plugin_pytest_stub(workspace / VENV), encoding="utf-8", newline="\n"
    )
