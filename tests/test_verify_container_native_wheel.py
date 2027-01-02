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


def test_local_container_retry_uses_fresh_wheel_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import shutil
    import subprocess
    import sys

    if sys.platform != "linux" or verifier.platform.machine() != "x86_64":
        pytest.skip("local helper builds Linux x86_64 wheels")
    repo = tmp_path / "checkout"
    ci = repo / "scripts" / "ci"
    ci.mkdir(parents=True)
    source = Path(__file__).resolve().parents[1] / "scripts" / "ci" / "build_container_image.sh"
    shutil.copyfile(source, ci / source.name)
    (ci / "verify_container_native_wheel.py").write_text("# fixture\n", encoding="utf-8")
    (ci / "build_installed_wheel_at_sha.sh").write_text(
        'set -eu\nmkdir -p "$3/native-dist" "$3/pure-dist"\n'
        '(set -C; echo sealed > "$3/native-dist/hol_guard-test.whl")\n'
        'echo "$3" >> "$CONTEXT_LOG"\n',
        encoding="utf-8",
    )
    (repo / "scripts" / "sync_repo_version.py").write_text("print('3.63.0')\n", encoding="utf-8")
    for name in ("Dockerfile", "docker-requirements.txt", "LICENSE", "README.md"):
        (repo / name).write_text("fixture\n", encoding="utf-8")
    (repo / ".gitignore").write_text(".venv/\nnative-dist/\n", encoding="utf-8")
    bin_dir = repo / ".venv" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "python").symlink_to(sys.executable)
    (repo / "native-dist").mkdir()
    existing = repo / "native-dist" / "hol_guard-existing.whl"
    existing.write_text("keep this wheel", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.test",
            "commit",
            "-qm",
            "fixture",
        ],
        check=True,
    )
    tools = tmp_path / "bin"
    tools.mkdir()
    docker = tools / "docker"
    docker.write_text(
        '#!/usr/bin/env bash\nset -eu\ncontext="${@: -1}"\n'
        'test -f "$context/native-dist/hol_guard-test.whl"\n'
        'test -f "$context/scripts/ci/verify_container_native_wheel.py"\n'
        'test ! -e "$context/pure-dist"\n'
        'exit "${DOCKER_EXIT:-0}"\n',
        encoding="utf-8",
    )
    docker.chmod(0o700)
    log = tmp_path / "contexts"
    monkeypatch.setenv("PATH", f"{tools}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("CONTEXT_LOG", str(log))
    command = ["bash", str(ci / source.name), "-t", "synthetic:local"]
    monkeypatch.setenv("DOCKER_EXIT", "19")
    assert subprocess.run(command, cwd=repo, check=False).returncode == 19
    monkeypatch.setenv("DOCKER_EXIT", "0")
    assert subprocess.run(command, cwd=repo, check=False).returncode == 0
    contexts = [Path(value) for value in log.read_text(encoding="utf-8").splitlines()]
    assert len(contexts) == len(set(contexts)) == 2
    assert all(not path.exists() for path in contexts)
    assert existing.read_text(encoding="utf-8") == "keep this wheel"
