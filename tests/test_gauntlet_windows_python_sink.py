"""The scripted lane recognises Guard's own sink as Windows spells it, and nothing close to it."""

from __future__ import annotations

import os
import shlex
import stat
from pathlib import Path

import pytest

from ci.gauntlet.claude_contained import python_sink_flags, routed_calls, sink_flags
from ci.gauntlet.private_files import new_private_file
from ci.gauntlet.windows_python_sink import windows_native_sink_flags, windows_python_sink_flags
from tests.test_gauntlet_claude_contained import CALL, DIGEST, _case

ROOTS = ("{{operator_home}}", "D:")


def _bootstrap(packages: str) -> str:
    return (
        f"import sys;sys.path.insert(0, '{packages}');"
        "from codex_plugin_scanner.cli import main;raise SystemExit(main(sys.argv[1:]))"
    )


def _argv(root: str = "D:", **overrides: str) -> list[str]:
    flags = {
        "--harness": "claude-code",
        "--guard-home": "{{fixture}}\\guard-home",
        "--workspace": "{{workspace}}",
        "--request-file": root + "\\Temp\\hol-guard-contained-test-1\\request.json",
        "--request-sha256": DIGEST,
        "--home": "{{home}}",
    } | overrides
    argv = [root + "\\scratch\\venv\\Scripts\\python.exe", "-I", "-c"]
    argv += [_bootstrap(root + "/scratch/venv/Lib/site-packages"), "guard", "execute-contained-test"]
    for flag, value in flags.items():
        argv += [flag, value]
    return argv


def _case_running(command: str) -> dict:
    case = _case(contained_request_proofs=[{"tool_call_id": CALL, "request_sha256": DIGEST}])
    case["guard_rows"][0]["response"]["hookSpecificOutput"]["updatedInput"]["command"] = command
    # Guard's Python sink answers its containment check in process, so no tap row records it.
    del case["guard_rows"][1:3]
    return case


@pytest.mark.parametrize("root", ROOTS)
def test_the_sink_guards_windows_python_starts_is_the_cases_own(root: str) -> None:
    command = shlex.join(_argv(root))
    flags = python_sink_flags(command)
    assert flags is not None
    assert flags["--guard-home"] == "{{fixture}}/guard-home"
    assert routed_calls("allow", _case_running(command)) == ({CALL}, None)


def _with(index: int, word: str) -> list[str]:
    argv = _argv()
    argv[index] = word
    return argv


@pytest.mark.parametrize(
    "argv",
    [
        _with(0, "D:\\scratch\\venv\\Scripts\\other.exe"),
        _with(0, "scratch\\venv\\Scripts\\python.exe"),
        _with(0, "D:\\scratch\\venv\\python.exe"),
        *(_with(0, f"D:\\scratch{joined}venv\\Scripts\\python.exe") for joined in (";x\\", "&x\\", "$(x)\\", "`x`\\")),
        _with(0, "D:\\other\\venv\\Scripts\\python.exe"),
        _with(1, "-E"),
        _with(3, _bootstrap("D:/other/venv/Lib/site-packages")),
        _with(3, _bootstrap("D:/scratch/venv/Lib/site-packages/planted")),
        _with(3, _bootstrap("D:/scratch/venv/Lib/site-packages") + ";import os"),
        _with(3, _bootstrap("D:/scratch/venv/../venv/Lib/site-packages")),
        _with(5, "execute-anything"),
        [*_argv(), "--extra"],
        _argv()[:-2],
    ],
)
def test_anything_close_to_the_windows_sink_is_not_it(argv: list[str]) -> None:
    assert windows_python_sink_flags(shlex.join(argv)) is None


def test_a_dotted_environment_is_not_the_sink_even_when_both_paths_agree() -> None:
    argv = _with(0, "D:\\scratch\\..\\venv\\Scripts\\python.exe")
    argv[3] = _bootstrap("D:/scratch/../venv/Lib/site-packages")
    assert windows_python_sink_flags(shlex.join(argv)) is None


def test_a_command_after_the_windows_sink_is_not_the_sink() -> None:
    command = shlex.join(_argv())
    for more in ("; whoami", " && whoami", " > out.txt", "\nwhoami", " $(whoami)"):
        assert windows_python_sink_flags(command + more) is None


def test_the_windows_sink_of_another_home_harness_or_workspace_is_not_bound() -> None:
    refused = (set(), ("harness-error", "contained route does not run the case's own sink"))
    for override in (
        {"--guard-home": "{{operator_home}}\\guard-home"},
        {"--harness": "codex"},
        {"--workspace": "D:\\elsewhere"},
    ):
        assert routed_calls("allow", _case_running(shlex.join(_argv(**override)))) == refused


def test_the_windows_sink_still_needs_the_digest_of_the_reviewed_call() -> None:
    case = _case_running(shlex.join(_argv()))
    case["contained_request_proofs"] = [{"tool_call_id": CALL, "request_sha256": "b" * 64}]
    differs = ("harness-error", "contained request digest differs from the input Guard reviewed")
    assert routed_calls("allow", case) == (set(), differs)


RUNTIME = "\\scratch\\venv\\Lib\\site-packages\\codex_plugin_scanner\\_native\\hol-guard-runtime.exe"


def _native(root: str = "D:", **overrides: str) -> list[str]:
    return [root + RUNTIME, "contained-workspace-sink", *_argv(root, **overrides)[6:]]


def _native_case(argv: list[str], answers: int = 1) -> dict:
    return _case_running(shlex.join(argv)) | {"resident_direct_answers": 0, "resident_receipt_answers": answers}


@pytest.mark.parametrize("root", ROOTS)
def test_the_installed_native_sink_on_windows_is_the_cases_own(root: str) -> None:
    flags = sink_flags(shlex.join(_native(root)))
    assert flags is not None
    assert flags["--guard-home"] == "{{fixture}}/guard-home"
    assert routed_calls("allow", _native_case(_native(root))) == ({CALL}, None)


@pytest.mark.parametrize(
    "argv",
    [
        *(
            ["D:\\scratch\\" + runtime, *_native()[1:]]
            for runtime in (
                "hol-guard-runtime.exe",
                "codex_plugin_scanner\\_native\\other.exe",
                "codex_plugin_scanner\\_native\\hol-guard-runtime.exe.bat",
                "..\\codex_plugin_scanner\\_native\\hol-guard-runtime.exe",
                "a;b\\codex_plugin_scanner\\_native\\hol-guard-runtime.exe",
                "$(x)\\codex_plugin_scanner\\_native\\hol-guard-runtime.exe",
            )
        ),
        [RUNTIME.lstrip("\\"), *_native()[1:]],
        [_native()[0], "hook", *_native()[2:]],
        [*_native(), "--extra"],
        _native()[:-2],
    ],
)
def test_anything_close_to_the_native_windows_sink_is_not_it(argv: list[str]) -> None:
    assert windows_native_sink_flags(shlex.join(argv)) is None
    assert routed_calls("allow", _native_case(argv)) == (
        set(),
        ("harness-error", "contained route does not run the case's own sink"),
    )


def test_a_command_after_the_native_windows_sink_is_not_the_sink() -> None:
    for more in ("; whoami", " && whoami", " > out.txt", "\nwhoami", " $(whoami)"):
        assert windows_native_sink_flags(shlex.join(_native()) + more) is None


def test_the_native_windows_sink_of_another_case_or_without_its_check_is_not_bound() -> None:
    for override in (
        {"--guard-home": "{{operator_home}}\\guard-home"},
        {"--harness": "codex"},
        {"--workspace": "D:\\elsewhere"},
        {"--home": "D:\\elsewhere"},
    ):
        assert routed_calls("allow", _native_case(_native(**override)))[0] == set()
    unanswered = ("harness-error", "the sink's containment check is not a native containment deny")
    assert routed_calls("allow", _native_case(_native(), answers=0)) == (set(), unanswered)


def test_a_private_file_is_new_exact_and_the_owners(tmp_path: Path) -> None:
    path = tmp_path / "value"
    with os.fdopen(new_private_file(path), "wb") as stream:
        stream.write(b"one\ntwo\n")
    assert path.read_bytes() == b"one\ntwo\n"
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        new_private_file(path)


@pytest.mark.skipif(os.name == "nt", reason="making a link needs a right a Windows account may lack")
def test_a_private_file_is_never_made_through_a_link(tmp_path: Path) -> None:
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(FileExistsError):
        new_private_file(tmp_path / "link")
    assert not (tmp_path / "elsewhere").exists()
