"""Publish one verified package from the authorized release workflow."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor
from email.parser import BytesParser
from pathlib import Path

REPOSITORY = "hashgraph-online/hol-guard"
PROJECTS = {"guard": "hol-guard", "scanner": "plugin-scanner"}
FEEDS = {"desktop-macos-arm64": "desktop-core-alpha-feed.yml", "desktop-linux-x64": "desktop-core-linux-feed.yml"}
INDEXES = {"pypi": "https://upload.pypi.org/legacy/", "testpypi": "https://test.pypi.org/legacy/"}


def require_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError(f"Missing or invalid release asset: {path.name}")


def check_distribution(path: Path, project: str, version: str) -> None:
    require_file(path)
    name = project.replace("-", "_")
    if path.name in {f"{name}-{version}.tar.gz", f"{project}-{version}.tar.gz"}:
        return
    if not path.name.startswith(f"{name}-{version}-") or path.suffix != ".whl":
        raise ValueError("Unexpected project, version or file in upload directory")
    with zipfile.ZipFile(path) as wheel:
        (metadata,) = [item for item in wheel.namelist() if item.endswith(".dist-info/METADATA")]
        message = BytesParser().parsebytes(wheel.read(metadata), headersonly=True)
        if message.get_all("Version") != [version] or message.get_all("Name") != [project]:
            raise ValueError("Wheel metadata does not match the authorized package")


def publish_python(package: str, version: str) -> None:
    registry = os.environ["REGISTRY"]
    url = INDEXES[registry]
    if registry == "testpypi" and package != "guard":
        raise ValueError("Only Guard is published to TestPyPI")
    if os.environ["GITHUB_EVENT_NAME"] == "pull_request" and registry != "testpypi":
        raise ValueError("Canaries can only publish to TestPyPI")
    directory = Path(os.environ["UPLOAD_DIR"])
    files = sorted(directory.iterdir())
    if not files or directory.is_symlink():
        raise ValueError("Expected a populated upload directory")
    # All checks finish before requesting a signing identity or uploading any bytes.
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda path: check_distribution(path, PROJECTS[package], version), files))
    subprocess.run([os.environ["SIGNING_PYTHON"], "-I", "-m", "pypi_attestations", "sign", *files], check=True)
    attestations = [Path(f"{path}.publish.attestation") for path in files]
    for path in attestations:
        require_file(path)
    subprocess.run(
        ["uv", "publish", "--no-config", "--trusted-publishing", "always", "--publish-url", url, *files, *attestations],
        check=True,
        env={key: value for key, value in os.environ.items() if not key.startswith("UV_PUBLISH_")},
    )


def digest(path: Path) -> str:
    require_file(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def publish_desktop(package: str, version: str) -> None:
    channel = os.environ["RELEASE_CHANNEL"]
    tag = {"stable": "v", "alpha": "alpha/v"}[channel] + version
    if os.environ["CORE_TAG"] != tag or ("a" in version) != (channel == "alpha") or ".dev" in version:
        raise ValueError("Unexpected Desktop release tag or channel")
    spec = json.loads((Path(__file__).resolve().parents[2] / "distributions" / package / "assets.json").read_text())
    target = spec["target"]
    if os.environ["RELEASE_TARGET"] != target:
        raise ValueError("Wrong Desktop target")
    base = Path(os.environ["RUNNER_TEMP"]) / "dist" / f"hol-guard-core-{version}-{target}"
    files = [Path(f"{base}{suffix}") for suffix in spec["suffixes"]]
    # Repeat the byte bindings after signing, attestation and the registry wait.
    with ThreadPoolExecutor(max_workers=4) as pool:
        hashes = list(pool.map(digest, files))
    for index in range(0, len(files), 3):
        marker = json.loads(files[index + 2].read_text())
        expected = {
            "version": version,
            "sourceTag": tag,
            "sourceCommit": os.environ["SOURCE_SHA"],
            "target": target,
            "binarySha256": hashes[index],
            "manifestSha256": hashes[index + 1],
        }
        if any(marker.get(key) != value for key, value in expected.items()):
            raise ValueError("Desktop asset binding changed before upload")
    subprocess.run(["gh", "release", "upload", tag, *files, "--repo", REPOSITORY], check=True)


def main(package: str) -> None:
    python = package in PROJECTS
    workflow = "publish.yml" if python else FEEDS[package]
    version = os.environ["VERSION" if python else "CORE_VERSION"]
    result = Path(os.environ["PUBLISH_RESULT"])
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
        or not os.environ.get("GITHUB_WORKFLOW_REF", "").startswith(f"{REPOSITORY}/.github/workflows/{workflow}@")
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:a[1-9][0-9]*|\.dev[0-9]+)?", version)
    ):
        raise ValueError("Expected an authorized release workflow and canonical package version")
    if python:
        publish_python(package, version)
    else:
        publish_desktop(package, version)
    # A missing script or an empty Dispat selection must not look like a completed upload.
    result.write_text(package, encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
