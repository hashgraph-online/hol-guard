"""The container accepts only its matching source-bound Linux native wheel."""

import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

import pytest
from scripts.ci import verify_container_native_wheel as verifier


@pytest.mark.parametrize("corruption", [None, "source_sha", "package_version", "target", "runtime_sha256"])
def test_container_wheel_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, corruption: str | None) -> None:
    monkeypatch.setattr(verifier.platform, "machine", lambda: "x86_64")
    source, version = "a" * 40, "3.63.0"
    runtime = b"synthetic runtime fixture"
    manifest = {
        "schema": "hol-guard-native-runtime.v1",
        "source_sha": source,
        "package_version": version,
        "target": "x86_64-unknown-linux-musl",
        "platform_tag": "manylinux_2_17_x86_64",
        "runtime_size": len(runtime),
        "runtime_sha256": hashlib.sha256(runtime).hexdigest(),
    }
    if corruption:
        manifest[corruption] = "different"
    with ZipFile(tmp_path / f"hol_guard-{version}-py3-none-manylinux_2_17_x86_64.whl", "w") as wheel:
        wheel.writestr("codex_plugin_scanner/_native/runtime-manifest.json", json.dumps(manifest))
        wheel.writestr("codex_plugin_scanner/_native/hol-guard-runtime", runtime)
    if corruption:
        with pytest.raises(ValueError):
            verifier.verify(tmp_path, source, version)
    else:
        verifier.verify(tmp_path, source, version)


def test_unsupported_container_architecture_is_explicit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(verifier.platform, "machine", lambda: "synthetic-arch")
    with pytest.raises(ValueError, match="does not support architecture"):
        verifier.verify(tmp_path, "a" * 40, "3.63.0")
