"""The multiprocessing-lock pytest case: its suite and a runner that runs it."""

from __future__ import annotations

from pathlib import Path

from .realism_venv import venv_pytest_stub

# A suite whose test takes a multiprocessing lock and queue, as a test of a
# worker pool does. Both need named POSIX semaphores, which the contained test
# sandbox must grant for the run to pass at all.
LOCKS_TEST_CASE = "omp-native-shell-pytest-multiprocessing-lock"
LOCKS_TEST = (
    "import multiprocessing\n\n\n"
    "def test_a_lock_guards_a_queue():\n"
    "    lock = multiprocessing.Lock()\n"
    "    with lock:\n"
    "        queue = multiprocessing.Queue()\n"
    "        queue.put(1)\n"
    "        assert queue.get(timeout=5) == 1\n"
)


def locks_pytest_stub(venv: Path) -> str:
    """The virtualenv's pytest stand-in, made to run the lock suite for real.

    The plain stand-in prints a pass without running anything, so it could
    not tell a sandbox that refuses the semaphores from one that grants them.
    """
    canned = 'print(".....")\nprint("5 passed in 0.12s")\n'
    stub = venv_pytest_stub(venv)
    assert stub.endswith(canned)
    return stub[: -len(canned)] + (
        "import os\n"
        "sys.path.insert(0, os.getcwd())\n"
        "import test_locks\n"
        "test_locks.test_a_lock_guards_a_queue()\n"
        'print(".")\n'
        'print("1 passed in 0.10s")\n'
    )
