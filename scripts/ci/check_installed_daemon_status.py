"""Exercise daemon status from the native wheel installed by dashboard CI."""

from __future__ import annotations

import io
import json
import os
import runpy
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import patch
from zipfile import ZipFile

_FEATURE = "daemon-status-report-v1"
_STALE_PID = 2_147_483_647
_STALE_PORT = 6174
_MANIFEST = "codex_plugin_scanner/_native/runtime-manifest.json"


@contextmanager
def _chdir(path: Path) -> Iterator[None]:
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def _check_package(wheel: Path) -> Path:
    from codex_plugin_scanner.guard.cli import daemon_status
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    prefix = Path(sys.prefix).resolve()
    module = Path(daemon_status.__file__).resolve()
    console = Path(sys.executable).parent / "hol-guard"
    assert module.is_relative_to(prefix) and console.is_file() and console.resolve().is_relative_to(prefix)
    package = module.parents[2]
    with ZipFile(wheel) as archive:
        for name in ("daemon_status.py", "daemon_status_legacy.py", "commands_support_service.py"):
            path = f"guard/cli/{name}"
            assert (package / path).read_bytes() == archive.read(f"codex_plugin_scanner/{path}")
        manifest_bytes = archive.read(_MANIFEST)
    bundled = package / "_native"
    assert (bundled / "runtime-manifest.json").read_bytes() == manifest_bytes
    expected = cast(dict[str, object], json.loads(manifest_bytes))
    status = native_runtime_status()
    assert status.mode == "auto" and status.available and status.compatible
    manifest, caps, identity = status.manifest, status.capabilities, status.identity
    assert manifest is not None and caps is not None and identity is not None
    assert identity.path.resolve() == (bundled / "hol-guard-runtime").resolve()
    assert identity.sha256 == manifest.runtime_sha256 == expected["runtime_sha256"]
    assert caps.build_sha == manifest.source_sha == expected["source_sha"]
    assert caps.runtime_version == manifest.package_version and _FEATURE in caps.features
    return console


def _observed_console(console: Path, args: list[str], home: Path) -> str:
    """Observe the installed dispatch while still executing the real helper."""
    from codex_plugin_scanner.guard.cli import daemon_status, daemon_status_legacy

    real = daemon_status._daemon_manage  # pyright: ignore[reportPrivateUsage]
    calls: list[str] = []

    def call(
        op: str,
        guard_home: Path,
        *,
        args: Mapping[str, object] | Callable[[], Mapping[str, object]] | None = None,
        extra_features: tuple[str, ...] = (),
    ) -> dict[str, object]:
        assert op == "status_report" and guard_home == home and extra_features == (_FEATURE,)
        calls.append(op)
        result = real(op, guard_home, args=args, extra_features=extra_features)
        assert result is not None and result.get("running") is False and "error" not in result
        return result

    def reject_legacy(*_args: object) -> None:
        raise AssertionError("matching installed daemon status selected legacy")

    output = io.StringIO()
    with (
        patch.object(sys, "argv", [str(console), *args]),
        patch.object(daemon_status, "_daemon_manage", call),
        patch.object(daemon_status_legacy, "legacy_daemon_status", reject_legacy),
        redirect_stdout(output),
    ):
        try:
            _ = runpy.run_path(str(console), run_name="__main__")
        except SystemExit as exc:
            if exc.code != 0:
                raise
        else:
            raise RuntimeError("installed console did not exit")
    assert calls == ["status_report"]
    return output.getvalue()


def _check_case(console: Path, home: Path, expected: dict[str, object], root: Path) -> None:
    from codex_plugin_scanner.version import __version__

    before = {entry.name: entry.read_bytes() for entry in home.iterdir()}
    args = ["daemon", "status", "--guard-home", str(home)]
    report: dict[str, object] = {
        "running": False,
        # The public emitter redacts paths under this test's isolated HOME.
        "guard_home": f"~/{home.name}",
        "version": __version__,
        "cli_version": __version__,
        "daemon_version": None,
        **expected,
    }
    for use_json in (False, True):
        argv = [*args, "--json"] if use_json else args
        actual = subprocess.check_output([sys.executable, "-I", str(console), *argv], cwd=root, text=True, timeout=15)
        assert actual == _observed_console(console, argv, home)
        if use_json:
            payload = cast(object, json.loads(actual))
            assert isinstance(payload, dict), "installed daemon status JSON is not an object"
            fields = cast(dict[str, object], payload)
            missing = sorted(report.keys() - fields.keys())
            changed = sorted(key for key in report.keys() & fields.keys() if fields[key] != report[key])
            extra = len(fields.keys() - report.keys())
            assert fields == report, (
                f"installed daemon status JSON: missing={missing}, changed={changed}, extra={extra}"
            )
        else:
            assert '"running": false' in actual and '"daemon_version": null' in actual
            for field in ("pid", "port"):
                if field in expected:
                    assert f'"{field}": {expected[field]}' in actual
                else:
                    assert f'"{field}":' not in actual
            assert '"url":' not in actual
    assert {entry.name: entry.read_bytes() for entry in home.iterdir()} == before


def main(wheel: Path) -> None:
    assert sys.flags.isolated and sys.prefix != sys.base_prefix and "HOL_GUARD_NATIVE_BINARY" not in os.environ
    assert os.environ.get("HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY") == "1"
    with TemporaryDirectory(prefix="guard-installed-daemon-status-") as scratch:
        root = Path(scratch).resolve()
        with (
            _chdir(root),
            patch.dict(
                os.environ,
                {
                    "HOME": str(root),
                    "XDG_CACHE_HOME": str(root / "cache"),
                    "XDG_CONFIG_HOME": str(root / "config"),
                    "XDG_DATA_HOME": str(root / "data"),
                    "XDG_STATE_HOME": str(root / "state"),
                },
            ),
        ):
            console = _check_package(wheel)
            absent, stale = root / "absent", root / "stale"
            absent.mkdir()
            stale.mkdir()
            state = stale / "daemon-state.json"
            _ = state.write_text(json.dumps({"pid": _STALE_PID, "port": _STALE_PORT}), encoding="utf-8")
            state.chmod(0o600)
            _check_case(console, absent, {}, root)
            _check_case(console, stale, {"pid": _STALE_PID, "port": _STALE_PORT}, root)
    print("Installed daemon status: absent and stale text/JSON used the native report without state changes.")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
