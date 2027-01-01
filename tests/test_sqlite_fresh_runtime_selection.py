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
        mode="auto",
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


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
@pytest.mark.parametrize(
    "bundle_state", ["absent", "empty-dir", "invalid", "dangling", "manifest", "linked-dir", "late"]
)
@pytest.mark.parametrize("mode", ["auto", "force"])
def test_developer_runtime_compatibility_requires_positive_bundle_absence(tmp_path, monkeypatch, bundle_state, mode):
    from codex_plugin_scanner.guard import native_runtime

    bundle = tmp_path / "package" / "_native" / "hol-guard-runtime"
    bundle.parent.parent.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    if bundle_state == "linked-dir":
        bundle.parent.symlink_to(tmp_path / "absent", target_is_directory=True)
    elif bundle_state != "absent":
        bundle.parent.mkdir()
        if bundle_state == "invalid":
            bundle.write_bytes(b"synthetic invalid runtime")
        elif bundle_state == "dangling":
            bundle.symlink_to(tmp_path / "absent")
        elif bundle_state == "manifest":
            bundle.with_name("runtime-manifest.json").write_text("{}")
    monkeypatch.setattr(native_runtime, "_bundled_runtime_candidate", lambda: bundle)
    monkeypatch.setattr(initializer, "_bundled_runtime_candidate", lambda: bundle)
    monkeypatch.setattr(initializer, "native_runtime_hostless", lambda: False)
    monkeypatch.setattr(
        initializer,
        "native_runtime_status",
        lambda **_kw: SimpleNamespace(
            mode=mode,
            available=True,
            compatible=True,
            manifest=None,
            identity=SimpleNamespace(sha256="synthetic", path=tmp_path / "developer-runtime"),
            capabilities=SimpleNamespace(features=(initializer._FEATURE,)),
        ),
    )

    def probe(**_kwargs):
        if bundle_state == "late":
            bundle.write_bytes(b"synthetic late bundle")
        return SimpleNamespace(available=False, compatible=False, identity=None)

    monkeypatch.setattr(initializer, "native_bundled_helper_status", probe)
    monkeypatch.setattr(initializer, "runtime_answer", lambda *_a, **_kw: pytest.fail("dispatched"))
    if mode == "force" and bundle_state in {"absent", "empty-dir"}:
        assert initializer.initialize_fresh_schema(home, deadline=1.0) is False
    else:
        with pytest.raises(RuntimeError, match="bundled fresh store runtime"):
            initializer.initialize_fresh_schema(home, deadline=1.0)
    assert not (home / "guard.db").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
def test_developer_runtime_compatibility_refuses_late_orphan(tmp_path, monkeypatch):
    from codex_plugin_scanner.guard import native_runtime

    bundle = tmp_path / "package" / "_native" / "hol-guard-runtime"
    bundle.parent.parent.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(native_runtime, "_bundled_runtime_candidate", lambda: bundle)
    monkeypatch.setattr(initializer, "_bundled_runtime_candidate", lambda: bundle)
    monkeypatch.setattr(initializer, "native_runtime_hostless", lambda: False)
    monkeypatch.setattr(
        initializer,
        "native_runtime_status",
        lambda **_kw: SimpleNamespace(
            mode="force",
            available=True,
            compatible=True,
            manifest=None,
            identity=SimpleNamespace(sha256="synthetic", path=tmp_path / "developer-runtime"),
            capabilities=SimpleNamespace(features=(initializer._FEATURE,)),
        ),
    )

    def probe(**_kwargs):
        (home / "guard.db-wal").write_bytes(b"synthetic orphan")
        return SimpleNamespace(available=False, compatible=False, identity=None)

    monkeypatch.setattr(initializer, "native_bundled_helper_status", probe)
    monkeypatch.setattr(initializer, "runtime_answer", lambda *_a, **_kw: pytest.fail("dispatched"))
    with pytest.raises(RuntimeError, match="orphaned SQLite sidecar"):
        initializer.initialize_fresh_schema(home, deadline=1.0)
    assert not (home / "guard.db").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX native fresh-store ownership only")
@pytest.mark.parametrize("state", ["absent", "invalid", "dangling", "late"])
def test_missing_forced_runtime_can_only_initialize_empty_schema_on_positive_absence(tmp_path, monkeypatch, state):
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.native_runtime_absence import native_runtime_hostless

    bundle = tmp_path / "package" / "_native" / "hol-guard-runtime"
    explicit = tmp_path / "forced-runtime"
    home = tmp_path / "home"
    home.mkdir()
    if state == "invalid":
        explicit.write_text("synthetic invalid")
    elif state == "dangling":
        explicit.symlink_to(tmp_path / "missing")
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    monkeypatch.setattr(native_runtime, "_bundled_runtime_candidate", lambda: bundle)
    monkeypatch.setattr(native_runtime, "_runtime_candidates", lambda: (explicit, bundle))

    def probe(**_kwargs):
        if state == "late":
            explicit.write_text("synthetic late candidate")
        return SimpleNamespace(available=False, compatible=False, identity=None)

    monkeypatch.setattr(initializer, "native_runtime_status", probe)
    monkeypatch.setattr(initializer, "runtime_answer", lambda *_a, **_kw: pytest.fail("dispatched"))
    assert not native_runtime_hostless()
    if state == "absent":
        assert initializer.initialize_fresh_schema(home, deadline=1.0) is False
    else:
        with pytest.raises(RuntimeError, match="selected fresh store runtime"):
            initializer.initialize_fresh_schema(home, deadline=1.0)
    assert not (home / "guard.db").exists()
