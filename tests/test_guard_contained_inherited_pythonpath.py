"""A contained run tells an inherited PYTHONPATH from one the command set."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime import restricted_pytest_sandbox as sandbox
from codex_plugin_scanner.guard.runtime.contained_command_prefix import _assignments_applied


def _asked(monkeypatch: pytest.MonkeyPatch, source: dict[str, str], tmp_path: Path) -> dict[str, object]:
    asked: dict[str, object] = {}

    def native(operation: str, fields: dict[str, object], expected: object) -> dict[str, str]:
        assert operation == "environment"
        asked.update(fields)
        return {}

    monkeypatch.setattr(sandbox, "restricted_native", native)
    sandbox._restricted_environment(
        source,
        workspace=tmp_path / "workspace",
        cwd=tmp_path / "workspace",
        private_home=tmp_path / "home",
        private_tmp=tmp_path / "tmp",
        allowed_executables=(),
    )
    return asked


def test_a_shell_pythonpath_is_sent_as_inherited(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    hook = "/outside/.cache/touch-hook/g4untlet0session"
    asked = _asked(monkeypatch, {"PYTHONPATH": hook, "LANG": "C"}, tmp_path)

    assert asked["inherited_pythonpath"] == hook
    assert asked["source"] == {"LANG": "C"}


def test_a_pythonpath_the_command_set_stays_in_the_strict_source(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with _assignments_applied({"PYTHONPATH": "/elsewhere"}):
        asked = _asked(monkeypatch, {"PYTHONPATH": "/elsewhere"}, tmp_path)

    assert "inherited_pythonpath" not in asked
    assert asked["source"] == {"PYTHONPATH": "/elsewhere"}
    assert sandbox.COMMAND_SETTING_NAMES.get() == frozenset()


def test_no_pythonpath_sends_no_inherited_value(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    asked = _asked(monkeypatch, {"LANG": "C"}, tmp_path)

    assert "inherited_pythonpath" not in asked


@pytest.mark.skipif(os.name == "nt", reason="the workspace sandbox starts scripts this way on macOS and Linux")
def test_the_launcher_never_passes_on_a_loader_variable(native_context_digest: Path, tmp_path: Path) -> None:
    """A script stays in the sandbox under a loader search path only because it starts without it."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    loader = {
        name: str(tmp_path / "lib")
        for name in (
            "DYLD_LIBRARY_PATH",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "LD_AUDIT",
            "BASH_ENV",
        )
    }

    environment = sandbox._restricted_environment(
        {**loader, "LC_SINK_FIXTURE": "kept"},
        workspace=workspace,
        cwd=workspace,
        private_home=tmp_path / "home",
        private_tmp=tmp_path / "tmp",
        allowed_executables=(),
    )

    assert environment["LC_SINK_FIXTURE"] == "kept"
    assert not loader.keys() & environment.keys()
