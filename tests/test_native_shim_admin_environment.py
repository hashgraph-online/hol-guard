"""Non-probe shim-admin facts must carry the Windows path-model keys."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_shim_admin as shim
from codex_plugin_scanner.guard.native_shim_admin import _facts

_WINDOWS_PATH_KEYS = (
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "USERNAME",
    "NoDefaultCurrentDirectoryInExePath",
)


def test_non_probe_facts_forward_the_windows_path_model_keys(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("USERPROFILE", r"C:\Users\ada")
    monkeypatch.setenv("HOMEDRIVE", "C:")
    monkeypatch.setenv("HOMEPATH", r"\Users\ada")
    monkeypatch.setenv("USERNAME", "ada")
    monkeypatch.setenv("NoDefaultCurrentDirectoryInExePath", "1")
    monkeypatch.setenv("SECRET_TOKEN", "not-forwarded")

    facts = _facts(full_environment=False, shim_dir=tmp_path)
    environ = facts["environ"]
    assert isinstance(environ, dict)
    assert environ["USERPROFILE"] == r"C:\Users\ada"
    assert environ["HOMEDRIVE"] == "C:"
    assert environ["HOMEPATH"] == r"\Users\ada"
    assert environ["USERNAME"] == "ada"
    assert environ["NoDefaultCurrentDirectoryInExePath"] == "1"
    assert "SECRET_TOKEN" not in environ
    for key in _WINDOWS_PATH_KEYS:
        assert key in environ


def test_reconcile_requires_its_own_native_capability(monkeypatch, tmp_path: Path) -> None:
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=object(),
        capabilities=SimpleNamespace(features=("resident-protocol-v2", "shim-admin-v4")),
    )
    monkeypatch.setattr(shim, "native_runtime_status", lambda **_kwargs: status)
    monkeypatch.setattr(shim, "_resolve_digest_home", lambda _home: pytest.fail("runtime is too old"))

    with pytest.raises(shim.NativeShimAdminError, match=shim.UNAVAILABLE):
        shim.native_shim_admin("reconcile", guard_home=tmp_path)
