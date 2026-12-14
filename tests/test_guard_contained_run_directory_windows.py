"""A `cwd` argument written with backslashes names a directory on Windows only."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.runtime import contained_run_directory as directory
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError


def test_a_backslash_path_is_read_on_windows(monkeypatch, tmp_path):
    # The name stands for a Windows path: the check reads the text, and this
    # host's file system keeps the backslash in a name.
    named = tmp_path / "sub\\dir"
    named.mkdir(parents=True)
    monkeypatch.setattr(directory, "_WINDOWS", True)
    found = directory.requested_directory("sub\\dir", workspace=tmp_path, home=tmp_path)
    assert found == named.resolve()


def test_a_backslash_is_still_refused_elsewhere(monkeypatch, tmp_path):
    monkeypatch.setattr(directory, "_WINDOWS", False)
    with pytest.raises(RestrictedPytestError):
        directory.requested_directory("sub\\dir", workspace=tmp_path, home=tmp_path)


def test_a_home_path_with_a_backslash_is_read_on_windows(monkeypatch, tmp_path):
    named = tmp_path / "home" / "sub"
    named.mkdir(parents=True)
    monkeypatch.setattr(directory, "_WINDOWS", True)
    found = directory.requested_directory("~\\sub", workspace=tmp_path, home=tmp_path / "home")
    assert found == named.resolve()
