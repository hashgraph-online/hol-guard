"""The Gauntlet's pytest quieting matches the runtime's, with the runtime's own test vectors."""

from __future__ import annotations

import pytest

from ci.gauntlet.quiet_pytest import quiet_command, quiet_pytest

QUIETED = [
    ("pytest", "pytest -q --no-header"),
    ("pytest tests/ -x", "pytest -q --no-header tests/ -x"),
    ("python -m pytest -xvs tests", "python -m pytest -q --no-header -xvs tests"),
    ("python3 -m pytest", "python3 -m pytest -q --no-header"),
    ("uv run pytest -k parse", "uv run pytest -q --no-header -k parse"),
    ("timeout 60 pytest tests", "timeout 60 pytest -q --no-header tests"),
    (".venv/bin/pytest tests", ".venv/bin/pytest -q --no-header tests"),
    ("py.test tests", "py.test -q --no-header tests"),
    ("cd pkg && pytest tests 2>&1 | tail -20", "cd pkg && pytest -q --no-header tests 2>&1 | tail -20"),
    (
        "source .venv/bin/activate && pytest -x; pytest docs",
        "source .venv/bin/activate && pytest -q --no-header -x; pytest -q --no-header docs",
    ),
    ("pytest -k sequence -v", "pytest -q --no-header -k sequence -v"),
    ("(pytest tests)", "(pytest -q --no-header tests)"),
    ("pytest tests && echo python -m pytest", "pytest -q --no-header tests && echo python -m pytest"),
    ("pytest tests && git diff --quiet", "pytest -q --no-header tests && git diff --quiet"),
    ("pytest tests_a && pytest -q tests_b", "pytest -q --no-header tests_a && pytest -q tests_b"),
    (
        "pytest tests >log 2>&1 && pytest docs <&0",
        "pytest -q --no-header tests >log 2>&1 && pytest -q --no-header docs <&0",
    ),
]

KEPT = [
    "ls tests",
    "pytest --no-header tests",
    "pytest -q tests",
    "python -m pytest -xq tests",
    "uv run pytest --quiet",
    "pytest tests -qq 2>&1 | tail -5",
    "pip install pytest",
    "pytest-watch tests",
    "echo pytest",
    "git commit -m 'fix; pytest passes'",
    'git commit -m "make pytest quiet"',
    "bash -c 'pytest tests'",
    "python3 << 'EOF'\nimport subprocess\nsubprocess.run(['pytest'])\nEOF",
    "grep -rn pytest setup.cfg",
    "echo 'unbalanced; pytest",
    "cat tox.ini; rg pytest",
    "pytest -q; echo done",
    "pytest '-q' tests",
    "echo python -m pytest tests",
    "pytest tests && printf '%s\\n' foo\\;pytest tests",
    "echo $(pytest tests)",
    "pytest tests 2>&1 -q",
    "pytest tests &>log --no-header",
    "pytest tests >&2 -xq",
]


@pytest.mark.parametrize(("command", "expected"), QUIETED)
def test_a_pytest_run_gets_the_quiet_flags_after_its_command_word(command: str, expected: str) -> None:
    assert quiet_command(command) == expected


@pytest.mark.parametrize("command", KEPT)
def test_a_command_it_cannot_quiet_keeps_its_bytes(command: str) -> None:
    assert quiet_command(command) is None


def test_input_without_a_text_command_is_left_alone() -> None:
    assert quiet_pytest({"command": ["pytest"]}) is None
    assert quiet_pytest({"file_path": "tests/test_x.py"}) is None
    assert quiet_pytest({"command": "pytest", "description": "run tests"}) == {
        "command": "pytest -q --no-header",
        "description": "run tests",
    }


def test_the_snapshot_digest_hashes_the_quieted_command(tmp_path) -> None:
    from ci.gauntlet.codex_contained import request_digest

    def row(command: str) -> dict:
        return {"payload": {"tool_input": {"command": command}, "cwd": str(tmp_path), "session_id": "s"}}

    assert request_digest(row("pytest tests")) == request_digest(row("pytest -q --no-header tests"))
    assert request_digest(row("ls tests")) != request_digest(row("ls -q tests"))
