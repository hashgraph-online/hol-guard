"""Current-runtime validation errors must not select the prior initializer."""

import os
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import sqlite_fresh_initializer as initializer


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
@pytest.mark.parametrize("hostless", [False, True])
def test_selected_runtime_failure_requires_stable_positive_absence(tmp_path, monkeypatch, hostless):
    outcomes = iter([hostless, False])
    monkeypatch.setattr(initializer, "native_runtime_hostless", lambda: next(outcomes))
    monkeypatch.setattr(
        initializer,
        "native_runtime_status",
        lambda **_kwargs: SimpleNamespace(available=False, compatible=False, identity=None),
    )
    monkeypatch.setattr(initializer, "runtime_answer", lambda *_a, **_kw: pytest.fail("dispatched"))
    with pytest.raises(RuntimeError, match="selected fresh store runtime"):
        initializer.initialize_fresh_schema(tmp_path, deadline=1.0)
    assert not (tmp_path / "guard.db").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
def test_installed_current_runtime_bundle_rejection_is_not_compatibility(tmp_path, monkeypatch):
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(sha256="synthetic"),
        capabilities=SimpleNamespace(features=(initializer._FEATURE,)),
    )
    monkeypatch.setattr(initializer, "native_runtime_hostless", lambda: False)
    monkeypatch.setattr(initializer, "native_runtime_status", lambda **_kw: status)
    monkeypatch.setattr(
        initializer,
        "native_bundled_helper_status",
        lambda **_kw: SimpleNamespace(available=False, compatible=False, identity=None),
    )
    monkeypatch.setattr(initializer, "runtime_answer", lambda *_a, **_kw: pytest.fail("dispatched"))
    with pytest.raises(RuntimeError, match="bundled fresh store runtime"):
        initializer.initialize_fresh_schema(tmp_path, deadline=1.0)
    assert not (tmp_path / "guard.db").exists()
