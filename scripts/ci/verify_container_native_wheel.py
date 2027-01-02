"""Check the source/version/runtime digest of the sealed container wheel."""

from __future__ import annotations

import hashlib
import json
import platform
import re
import sys
from pathlib import Path
from zipfile import ZipFile


def verify(directory: Path, source: str, version: str) -> None:
    if re.fullmatch(r"[0-9a-f]{40}", source) is None or not version:
        raise ValueError("Container requires an exact native wheel source and version")
    arches = {
        "x86_64": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64"),
        "aarch64": ("aarch64-unknown-linux-musl", "manylinux_2_17_aarch64"),
    }
    machine = platform.machine()
    if machine not in arches:
        raise ValueError(f"Container native wheel does not support architecture {machine}")
    target, tag = arches[machine]
    wheels = list(directory.glob("*.whl"))
    if len(wheels) != 1 or wheels[0].name != f"hol_guard-{version}-py3-none-{tag}.whl":
        raise ValueError("Container requires exactly one matching Linux native wheel")
    native = "codex_plugin_scanner/_native/"
    with ZipFile(wheels[0]) as wheel:
        if len(wheel.namelist()) != len(set(wheel.namelist())):
            raise ValueError("Container native wheel contains duplicate entries")
        manifest = json.loads(wheel.read(native + "runtime-manifest.json"))
        if (
            manifest["schema"] != "hol-guard-native-runtime.v1"
            or manifest["source_sha"] != source
            or manifest["package_version"] != version
            or manifest["target"] != target
            or manifest["platform_tag"] != tag
        ):
            raise ValueError("Container native wheel identity mismatch")
        digest = hashlib.sha256()
        size = 0
        with wheel.open(native + "hol-guard-runtime") as binary:
            for chunk in iter(lambda: binary.read(1024 * 1024), b""):
                size += len(chunk)
                if size > 192 * 1024 * 1024:
                    raise ValueError("Container native runtime exceeds its bound")
                digest.update(chunk)
        if size != manifest["runtime_size"] or digest.hexdigest() != manifest["runtime_sha256"]:
            raise ValueError("Container native runtime digest mismatch")


if __name__ == "__main__":
    verify(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
