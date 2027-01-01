"""Verify packaged-binary recognition through the actual current or prior wheel."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
from zipfile import ZipFile

import pytest

from codex_plugin_scanner.checks import security_binaries as binaries
from codex_plugin_scanner.checks.security import MAX_SCAN_FILE_BYTES, ScanBudgetExceededError, _scan_all_files
from codex_plugin_scanner.guard import native_runtime
from tests.test_installed_surface_read_retirement import _selected_identity
from tests.test_security_binaries import _thin

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]


def test_installed_packaged_binary_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(binaries.__file__).read_bytes() == archive.read("codex_plugin_scanner/checks/security_binaries.py")
    status = native_runtime.native_runtime_status()
    assert status.capabilities is not None
    assert ("native-scanner-packaged-binary-v1" in status.capabilities.features) == (kind == "current")
    root = tmp_path / "plugin"
    root.mkdir()
    binary = root / "synthetic-tool"
    binary.write_bytes(_thin(MAX_SCAN_FILE_BYTES + 1024, signed=False))
    original = native_runtime._run_native_process
    calls = []

    def observe(path, args, **kwargs):
        if args == ("scanner-packaged-binary", "--stdin"):
            assert Path(path).resolve() == selected[0]
            wire = json.loads(kwargs["input_text"])
            absolute = str(binary.absolute())
            encoded = absolute.encode("utf-16-le", "surrogatepass") if os.name == "nt" else os.fsencode(absolute)
            assert wire == {
                "schema": "guard.scanner-packaged-binary.v1",
                "path_encoding": "utf16le" if os.name == "nt" else "os_bytes",
                "path_hex": encoded.hex(),
            }
            calls.append(args)
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    uninspected = []
    assert _scan_all_files(root, uninspected=uninspected) == []
    assert len(uninspected) == 1
    assert uninspected[0].binary == binaries.PackagedBinary("mach-o", 1, False)
    report = binaries.uninspected_binary_check(root, uninspected)
    assert not report.completed and not report.passed
    assert report.findings[0].rule_id == "UNINSPECTED_PACKAGED_BINARY"

    # A malformed oversized file cannot become an uninspected-binary claim.
    with binary.open("ab") as handle:
        handle.write(b"synthetic trailing byte")
    with pytest.raises(ScanBudgetExceededError):
        _scan_all_files(root, uninspected=[])
    assert len(calls) == (2 if kind == "current" else 0)
    assert _selected_identity(kind) == selected


def test_installed_packaged_binary_parent_alias_current_or_prior(tmp_path: Path) -> None:
    import subprocess

    target = tmp_path / "target"
    target.mkdir()
    (target / "fixture").write_bytes(_thin(8192))
    alias = tmp_path / "alias"
    if os.name == "nt":
        command_processor = Path(os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe"))
        subprocess.run(
            [str(command_processor), "/d", "/c", "mklink", "/J", str(alias), str(target)],
            check=True,
            capture_output=True,
        )
    else:
        alias.symlink_to(target, target_is_directory=True)
    assert binaries.inspect_packaged_binary(alias / "fixture") == binaries.PackagedBinary("mach-o", 1, True)


@pytest.mark.skipif(os.name == "nt", reason="POSIX filesystem bytes only")
def test_installed_packaged_binary_non_utf8_current_or_prior(tmp_path: Path) -> None:
    non_unicode = tmp_path / os.fsdecode(b"fixture-\xff")
    try:
        non_unicode.write_bytes(_thin(8192))
    except OSError as exc:
        if exc.errno != errno.EILSEQ:
            raise
        pytest.skip("filesystem rejects non-UTF-8 names")
    assert binaries.inspect_packaged_binary(non_unicode) == binaries.PackagedBinary("mach-o", 1, True)
