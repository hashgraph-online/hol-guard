"""The advisory wheel probe accepts sealed evaluator cache hits only."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.cli import advisory_cache_read
from scripts.ci.check_installed_advisory_reads import _check_package


@pytest.mark.parametrize(
    "defect", [None, "build", "digest", "archive-runtime", "manifest", "path", "feature", "module"]
)
def test_advisory_probe_binds_cached_runtime_to_sealed_wheel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: str | None
) -> None:
    cached_sha = "a" * 40
    runtime = b"synthetic sealed runtime"
    digest = hashlib.sha256(runtime).hexdigest()
    package = tmp_path / "site" / "codex_plugin_scanner"
    bundled = package / "_native"
    module = package / "guard/cli/advisory_cache_read.py"
    console = tmp_path / "bin/hol-guard"
    wheel = tmp_path / "artifact.whl"
    files = {
        "guard/cli/advisory_cache_read.py": b"advisory source",
        "guard/cli/commands_dispatch_admin.py": b"dispatcher source",
        "_native/runtime-manifest.json": json.dumps({"source_sha": cached_sha, "runtime_sha256": digest}).encode(),
        "_native/hol-guard-runtime": runtime,
    }
    with ZipFile(wheel, "w") as archive:
        for name, content in files.items():
            archive.writestr(
                f"codex_plugin_scanner/{name}",
                b"wrong bytes" if defect == "archive-runtime" and name == "_native/hol-guard-runtime" else content,
            )
            path = package / name
            path.parent.mkdir(parents=True, exist_ok=True)
            _ = path.write_bytes(content)
    if defect == "manifest":
        _ = (bundled / "runtime-manifest.json").write_bytes(b"{}")
    if defect == "module":
        _ = module.write_bytes(b"other source")
    console.parent.mkdir()
    console.touch()
    monkeypatch.setattr(sys, "prefix", str(tmp_path))
    monkeypatch.setattr(sys, "executable", str(console.parent / "python"))
    monkeypatch.setattr(advisory_cache_read, "__file__", str(module))
    monkeypatch.setenv("GITHUB_SHA", "b" * 40)
    status = SimpleNamespace(
        mode="auto",
        available=True,
        compatible=True,
        identity=SimpleNamespace(
            path=(tmp_path if defect == "path" else bundled) / "hol-guard-runtime",
            sha256="0" * 64 if defect == "digest" else digest,
        ),
        manifest=SimpleNamespace(runtime_sha256=digest, source_sha=cached_sha, package_version="3.62.0"),
        capabilities=SimpleNamespace(
            build_sha="c" * 40 if defect == "build" else cached_sha,
            runtime_version="3.62.0",
            features=() if defect == "feature" else ("guard-store-advisory-cli-read-v4",),
        ),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: status)
    if defect is None:
        assert _check_package(wheel) == console
    else:
        with pytest.raises(RuntimeError, match=r"sealed wheel|identity or advisory read capability"):
            _ = _check_package(wheel)
