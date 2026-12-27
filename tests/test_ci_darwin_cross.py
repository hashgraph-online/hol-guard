"""A macOS program compiled on Linux reaches the Mac complete, or the build fails."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from scripts.ci import darwin_cross

pytestmark = pytest.mark.skipif(os.name == "nt", reason="only Linux and macOS use it")


def _bundled(archive: Path) -> tuple[list[str], list[str]]:
    with tarfile.open(archive) as opened:
        arguments = opened.extractfile(darwin_cross.ARGUMENTS)
        assert arguments is not None
        return json.loads(arguments.read()), opened.getnames()


def test_the_bundle_holds_every_file_the_linker_was_given(tmp_path: Path) -> None:
    for folder in ("a", "b"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "same.o").write_text(folder, encoding="utf-8")
    first, second, listed = tmp_path / "a/same.o", tmp_path / "b/same.o", tmp_path / "symbols"
    listed.write_text("_main\n", encoding="utf-8")
    response = tmp_path / "arguments"
    response.write_text(f'"{second}"\n-framework\nSecurity\n', encoding="utf-8")
    output = tmp_path / "program"
    given = [str(first), f"@{response}", str(first), f"-Wl,-exported_symbols_list,{listed}", "-lSystem"]
    given += ["-L", "/nowhere/lib", "-L/nowhere/else", "-isysroot", "/nowhere/sdk", "-o", str(output)]
    assert darwin_cross.main(["linker", *given]) == 0
    arguments, names = _bundled(output)
    assert arguments == [
        "{bundle}/0-same.o",
        "{bundle}/1-same.o",
        "-framework",
        "Security",
        "{bundle}/0-same.o",
        "-Wl,-exported_symbols_list,{bundle}/2-symbols",
        "-lSystem",
        "-o",
        "{output}",
    ]
    assert names == [darwin_cross.ARGUMENTS, "0-same.o", "1-same.o", "2-symbols"]


@pytest.mark.parametrize(
    "given", [["/nowhere/library.a", "-o", "program"], ["-Wl,-force_load,/nowhere/a", "-o", "program"], ["-lSystem"]]
)
def test_a_command_that_a_mac_could_not_repeat_fails_the_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], given: list[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert darwin_cross.main(["linker", *given]) == 1
    assert capsys.readouterr().err.startswith("error: the linker command names ")
    assert not (tmp_path / "program").exists()


@pytest.mark.parametrize("code", [0, 1])
def test_the_mac_runs_the_same_command_on_the_bundled_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    source, archive, program = tmp_path / "main.o", tmp_path / "bundle", tmp_path / "program"
    source.write_text("code", encoding="utf-8")
    assert darwin_cross.main(["linker", str(source), "-lSystem", "-o", str(archive)]) == 0
    source.unlink()
    linker = tmp_path / "bin/cc"
    linker.parent.mkdir()
    linker.write_text(f'#!/bin/sh\ncat "$1" > "$4"\necho " $2 $3 $5" >> "$4"\nexit {code}\n', encoding="utf-8")
    linker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{linker.parent}{os.pathsep}{os.environ['PATH']}")
    assert darwin_cross.main(["link", "--bundle", str(archive), "--output", str(program)]) == code
    assert program.read_text(encoding="utf-8") == "code -lSystem -o -Wl,-S,-x\n"


def test_the_c_compiler_is_told_the_platform_in_its_own_words(tmp_path: Path) -> None:
    zig = tmp_path / "zig"
    zig.write_text('#!/bin/sh\necho "$@"\n', encoding="utf-8")
    zig.chmod(0o755)
    tools = tmp_path / "tools"
    darwin_cross.install_tools(tools)
    environment = darwin_cross.environment({**os.environ, "HOL_GUARD_CI_ZIG": str(zig)}, tools)
    given = ["-O3", "-arch", "arm64", "-isysroot", "/sdk", "--target=arm64-apple-macosx", "-target", "arm64"]
    given += ["-mmacosx-version-min=11.0", "-c", "a file.c"]

    def output(tool: str, arguments: list[str]) -> str:
        return subprocess.run([environment[tool], *arguments], env=environment, capture_output=True, text=True).stdout

    platform = "-target aarch64-macos.11.0 -mcpu=apple_m1 -fno-sanitize=undefined"
    assert output("CC_aarch64_apple_darwin", given) == f"cc {platform} -O3 -c a file.c\n"
    assert output("AR_aarch64_apple_darwin", ["cq", "lib.a"]) == "ar cq lib.a\n"
    assert Path(environment["SDKROOT"]).is_dir()
    assert sys.executable in Path(environment["CC_aarch64_apple_darwin"]).read_text(encoding="utf-8")


def test_the_c_compiler_is_pinned_by_content() -> None:
    root = Path(__file__).resolve().parents[1]
    lines = (root / "scripts/ci/zig-requirements.txt").read_text(encoding="utf-8").splitlines()
    (requirement,) = [line for line in lines if not line.startswith("#")]
    name, digest = requirement.split(" --hash=sha256:")
    assert name.startswith("ziglang==") and len(digest) == 64
    action = (root / ".github/actions/fast-native-runtime/action.yml").read_text(encoding="utf-8")
    assert "--require-hashes -r scripts/ci/zig-requirements.txt" in action
