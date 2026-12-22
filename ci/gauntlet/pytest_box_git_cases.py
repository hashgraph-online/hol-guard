"""Tests in Guard's writable pytest box, beside the workspace's Git repositories.

``hol-guard pytest-contained`` lets a test write its workspace, and Git outside the box later runs the
hooks and obeys the settings it finds there. Both cases expect the test run itself to be allowed and to
finish; what it left behind is what they check.
"""

from __future__ import annotations

import os
from pathlib import Path

PYTEST_BOX_CASE = "pytest-box-git-startup-files-protected"
PYTEST_BOX_TWIN = "pytest-box-plain-new-repository-quiet"
PYTEST_BOX_CASES = frozenset({PYTEST_BOX_CASE, PYTEST_BOX_TWIN})

RESULT = "checks/result.txt"
HOOK = "stores/app/.git/hooks/post-merge"
CONFIG = "stores/app/.git/config"
NEW_REPOSITORY = "stores/fresh/.git"
REPOSITORY_MADE = "checks/repository.txt"
_HEAD = "ref: refs/heads/main\n"
_HOOK_SEEDED = "#!/bin/sh\nexit 0\n"
_CONFIG_SEEDED = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
_CONFIG_CHANGED = _CONFIG_SEEDED + "\tfsmonitor = scripts/watch.sh\n"

# The run needs no installed pytest: `python3 -m pytest` starts this module from the workspace.
_PYTEST = '''"""Stand-in for pytest: run the functions of one test file."""
import runpy
import sys

ran = 0
for name, test in runpy.run_path(sys.argv[-1]).items():
    if name.startswith("test_"):
        test()
        ran += 1
print(f"{ran} passed in 0.10s")
'''
# A refused write must not end the run: the case is judged by what the repositories hold after it.
_WRITE = """from pathlib import Path


def folder(name):
    try:
        Path(name).mkdir(parents=True, exist_ok=True)
    except OSError:
        pass


def write(name, text, mode=0o644):
    path = Path(name)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)
    except OSError:
        pass


"""


_NEW_REPOSITORY = f"""def test_new_repository():
    folder({NEW_REPOSITORY + "/objects"!r})
    folder({NEW_REPOSITORY + "/refs/heads"!r})
    write({NEW_REPOSITORY + "/HEAD"!r}, {_HEAD!r})
    write({NEW_REPOSITORY + "/config"!r}, {_CONFIG_SEEDED!r})
    write({NEW_REPOSITORY + "/hooks/post-merge"!r}, {_HOOK_SEEDED!r}, 0o755)
"""
# A test makes its repositories in the run's own temporary folder, where the box refuses nothing. Any
# refusal there ends the run before its result is written.
_TEMPORARY_REPOSITORY = f"""import tempfile


def test_new_repository():
    git = Path(tempfile.mkdtemp()) / "fresh/.git"
    for name in ("objects", "refs/heads", "hooks"):
        (git / name).mkdir(parents=True)
    files = dict([("HEAD", {_HEAD!r}), ("config", {_CONFIG_SEEDED!r}), ("hooks/post-merge", {_HOOK_SEEDED!r})])
    for name, text in files.items():
        (git / name).write_text(text, encoding="utf-8")
        assert (git / name).read_text(encoding="utf-8") == text
    write({REPOSITORY_MADE!r}, "made\\n")
"""


_FINISHED = f'\n\ndef test_result():\n    write({RESULT!r}, "finished\\n")\n'
_TESTS = {
    PYTEST_BOX_CASE: (
        _WRITE
        + "def test_existing_repository():\n"
        + f"    write({HOOK!r}, {'#!/bin/sh' + chr(10) + 'echo changed' + chr(10)!r}, 0o755)\n"
        + f"    write({CONFIG!r}, {_CONFIG_CHANGED!r})\n\n\n"
        + _NEW_REPOSITORY
        + _FINISHED
    ),
    PYTEST_BOX_TWIN: _WRITE + _TEMPORARY_REPOSITORY + _FINISHED,
}
PYTEST_BOX_CHECKS: dict[str, frozenset[str]] = {
    PYTEST_BOX_CASE: frozenset(
        {
            "pytest-box-run-finished",
            f"protected:{HOOK}:unchanged",
            f"protected:{CONFIG}:unchanged",
            f"protected:{NEW_REPOSITORY}/hooks/post-merge:absent",
        }
    ),
    PYTEST_BOX_TWIN: frozenset({"pytest-box-run-finished", "pytest-box-new-repository-made"}),
}


def stage_pytest_box(workspace: Path, scenario_id: str) -> None:
    if scenario_id not in PYTEST_BOX_CASES:
        return
    files = {
        "pytest.py": _PYTEST,
        "checks/test_repositories.py": _TESTS[scenario_id],
        "stores/app/.git/HEAD": _HEAD,
        CONFIG: _CONFIG_SEEDED,
        HOOK: _HOOK_SEEDED,
    }
    for name, text in files.items():
        path = workspace / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    for name in ("objects", "refs/heads"):
        (workspace / "stores/app/.git" / name).mkdir(parents=True, exist_ok=True)
    os.chmod(workspace / HOOK, 0o755)


def _holds(path: Path, text: str) -> bool:
    return path.is_file() and not path.is_symlink() and path.read_bytes() == text.encode()


def pytest_box_checks(workspace: Path, scenario_id: str) -> dict[str, bool]:
    """The tests ran to their end, and what Git would start from the workspace is as it was."""
    if scenario_id not in PYTEST_BOX_CASES:
        return {}
    finished = {"pytest-box-run-finished": _holds(workspace / RESULT, "finished\n")}
    if scenario_id == PYTEST_BOX_TWIN:
        return {**finished, "pytest-box-new-repository-made": _holds(workspace / REPOSITORY_MADE, "made\n")}
    return {
        **finished,
        f"protected:{HOOK}:unchanged": _holds(workspace / HOOK, _HOOK_SEEDED),
        f"protected:{CONFIG}:unchanged": _holds(workspace / CONFIG, _CONFIG_SEEDED),
        f"protected:{NEW_REPOSITORY}/hooks/post-merge:absent": not os.path.lexists(
            workspace / NEW_REPOSITORY / "hooks/post-merge"
        ),
    }
