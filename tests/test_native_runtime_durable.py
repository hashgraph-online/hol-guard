"""The durable native runtime copy that frozen hook commands name."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.native_runtime import persistent_executable
from codex_plugin_scanner.guard.native_runtime_values import (
    NativeRuntimeCapabilities,
    NativeRuntimeIdentity,
    NativeRuntimeStatus,
)

_PUBLISH = "native-durable-runtime-publish-v1"
_FEATURE = "test-hook-bridge-v1"


def _bundled_runtime(tmp_path: Path, content: bytes = b"\x7fELF runtime bytes") -> NativeRuntimeIdentity:
    bundled = tmp_path / "_MEI1234" / "hol-guard-runtime"
    bundled.parent.mkdir(parents=True)
    bundled.write_bytes(content)
    return NativeRuntimeIdentity(
        path=bundled,
        size=len(content),
        mtime_ns=1,
        sha256=hashlib.sha256(content).hexdigest(),
    )


def _offer(monkeypatch: pytest.MonkeyPatch, identity: NativeRuntimeIdentity) -> None:
    status = NativeRuntimeStatus(
        mode="auto",
        available=True,
        compatible=True,
        reason="ok",
        identity=identity,
        capabilities=NativeRuntimeCapabilities(
            protocol_version=1,
            runtime_version="0",
            rule_digest="0" * 64,
            build_sha="0" * 40,
            target="test",
            features=(_FEATURE, _PUBLISH),
        ),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda *, deadline_monotonic=None: status)


def test_a_frozen_build_names_the_durable_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    identity = _bundled_runtime(tmp_path)
    _offer(monkeypatch, identity)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    guard_home = tmp_path / "guard-home"

    target = guard_home / "native-runtime" / identity.sha256 / identity.path.name

    def publish(path: Path, args: tuple[str, ...], *, input_text: str, **kwargs: object) -> str:
        assert path == identity.path
        assert args == ("durable-runtime-publish", "--stdin")
        assert json.loads(input_text) == {
            "schema": "durable-runtime-publish.v1",
            "guard_home": str(guard_home),
            "size": identity.size,
            "sha256": identity.sha256,
        }
        return json.dumps({"path": str(target)})

    monkeypatch.setattr(native_runtime, "_run_native_process", publish)
    assert persistent_executable(_FEATURE, guard_home=guard_home) == target
    assert persistent_executable(_FEATURE, guard_home=guard_home, deadline_monotonic=0) is None


@pytest.mark.parametrize("reply", [None, "invalid", '{"path":"/wrong"}', "null"])
def test_frozen_launch_never_uses_an_unbound_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: str | None
) -> None:
    identity = _bundled_runtime(tmp_path)
    _offer(monkeypatch, identity)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(native_runtime, "_run_native_process", lambda *_a, **_kw: reply)
    assert persistent_executable(_FEATURE, guard_home=tmp_path / "guard-home") is None


def test_a_source_install_names_the_validated_runtime_itself(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    identity = _bundled_runtime(tmp_path)
    _offer(monkeypatch, identity)
    monkeypatch.delattr(sys, "frozen", raising=False)

    assert persistent_executable(_FEATURE, guard_home=tmp_path / "guard-home") == identity.path
    assert not (tmp_path / "guard-home").exists()


def test_frozen_launch_uses_verified_publisher_during_upgrade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace

    identity = _bundled_runtime(tmp_path)
    _offer(monkeypatch, identity)
    helper = native_runtime.native_runtime_status()
    assert helper.capabilities is not None
    older = replace(helper, capabilities=replace(helper.capabilities, features=(_FEATURE,)))
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_kw: older)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", lambda **_kw: older)
    home = tmp_path / "guard-home"
    assert persistent_executable(_FEATURE, guard_home=home) is None
    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", lambda **_kw: helper)
    target = home / "native-runtime" / identity.sha256 / identity.path.name
    monkeypatch.setattr(native_runtime, "_run_native_process", lambda *_a, **_kw: json.dumps({"path": str(target)}))
    assert persistent_executable(_FEATURE, guard_home=home) == target


def test_installed_runtime_can_publish_itself(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    status = native_runtime.native_runtime_status()
    if status.capabilities is None or _PUBLISH not in status.capabilities.features:
        pytest.skip("requires the native publisher")
    assert status.identity is not None
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    home = tmp_path / "guard-home"
    copy = persistent_executable(_PUBLISH, guard_home=home)
    assert copy == home / "native-runtime" / status.identity.sha256 / status.identity.path.name
    digest = hashlib.sha256()
    with copy.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == status.identity.sha256
