"""Run the passive reliability CLI from the native wheel installed by dashboard CI."""

from __future__ import annotations

import io
import json
import os
import re
import runpy
import subprocess
import sys
import time
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import patch
from zipfile import ZipFile

_FEATURE = "daemon-reliability-text-v1"
_RAW_SCHEMA = "hol-guard-daemon-reliability.v1"
_PROCESS_PREFIX = "Daemons besides the published one: "
_PROCESS_TEXT = re.compile(r"(?:unknown|none|[1-9][0-9]*(?:, [1-9][0-9]*)*)")


def _installed_console(wheel: Path) -> Path:
    from codex_plugin_scanner.guard.cli import doctor_reliability
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    prefix = Path(sys.prefix).resolve()
    module = Path(doctor_reliability.__file__).resolve()
    console = Path(sys.executable).parent / "hol-guard"
    assert module.is_relative_to(prefix) and console.is_file() and console.resolve().is_relative_to(prefix)
    package = module.parents[2]
    bundled = package / "_native"
    with ZipFile(wheel) as archive:
        for name in (
            "guard/cli/doctor_reliability.py",
            "guard/mdm/runtime_request.py",
            "guard/native_daemon_manage.py",
            "guard/native_daemon_reliability.py",
        ):
            assert (package / name).read_bytes() == archive.read(f"codex_plugin_scanner/{name}")
        manifest_bytes = archive.read("codex_plugin_scanner/_native/runtime-manifest.json")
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


def _observe(console: Path, args: list[str], home: Path) -> str:
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.cli import commands_router, doctor_reliability

    real = native_runtime._run_native_process  # pyright: ignore[reportPrivateUsage]
    matching = native_runtime.native_runtime_status().identity
    assert matching is not None
    calls: list[str] = []
    text = "--json" not in args

    def invoke(
        program: Path, options: tuple[str, ...], *, input_text: str, timeout_seconds: float, output_limit: int
    ) -> str | None:
        assert program.resolve() == matching.path.resolve() and options == ("daemon-manage", "--stdin")
        request = cast(dict[str, object], json.loads(input_text))
        assert request["op"] == "reliability" and request["guard_home"] == str(home)
        expected_args: dict[str, object] = {"days": 30, "processes": True}
        if sys.platform == "darwin":
            expected_args["crash_reports_dir"] = str(home.parent / "Library" / "Logs" / "DiagnosticReports")
        if text:
            expected_args["format"] = "text"
        assert request["args"] == expected_args
        assert output_limit == (132 if text else 64) * 1024
        calls.append("reliability")
        answer = real(
            program, options, input_text=input_text, timeout_seconds=timeout_seconds, output_limit=output_limit
        )
        assert answer is not None
        parsed = cast(dict[str, object], json.loads(answer))
        assert parsed["schema"] == (_FEATURE if text else _RAW_SCHEMA)
        if text:
            assert set(parsed) == {"schema", "text"} and isinstance(parsed["text"], str)
            _ = _stable_text(parsed["text"])
        else:
            _ = _stable_json(answer)
        return answer

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("installed reliability entered legacy rendering or lifecycle maintenance")

    out = io.StringIO()
    with (
        patch.object(sys, "argv", [str(console), *args]),
        patch.object(native_runtime, "_run_native_process", invoke),
        patch.object(doctor_reliability, "render_reliability_report", forbidden),
        patch.object(commands_router, "enforce_lifecycle_gate", forbidden),
        redirect_stdout(out),
    ):
        try:
            _ = runpy.run_path(str(console), run_name="__main__")
        except SystemExit as error:
            if error.code != 0:
                raise
        else:
            raise RuntimeError("installed console did not exit")
    assert calls == ["reliability"]
    return out.getvalue()


def _stable_text(text: str) -> str:
    lines = text.split("\n")
    matches = [i for i, line in enumerate(lines) if line.startswith(_PROCESS_PREFIX)]
    assert len(matches) == 1
    index = matches[0]
    assert _PROCESS_TEXT.fullmatch(lines[index].removeprefix(_PROCESS_PREFIX)) is not None
    lines[index] = _PROCESS_PREFIX
    return "\n".join(lines)


def _stable_json(raw: str) -> dict[str, object]:
    result = cast(dict[str, object], json.loads(raw))
    window = cast(dict[str, object], result["window"])
    since, until = window.pop("since_ns"), window.pop("until_ns")
    assert type(since) is int and type(until) is int and until - since == 30 * 86_400 * 10**9
    assert window == {"days": 30} and result["schema"] == _RAW_SCHEMA
    scan = result["orphaned_daemons"]
    assert isinstance(scan, dict)
    processes = cast(dict[str, object], scan)
    assert set(processes) == {"status", "published_pid", "pids"}
    status, pids = processes.pop("status"), processes.pop("pids")
    published = processes["published_pid"]
    assert published is None or (type(published) is int and published > 0)
    assert isinstance(pids, list)
    pid_list = cast(list[object], pids)
    assert all(type(pid) is int and pid > 0 for pid in pid_list)
    assert status == "known" or (status == "unknown" and not pid_list)
    return result


def _snapshot(home: Path) -> dict[Path, bytes | None]:
    return {p.relative_to(home): p.read_bytes() if p.is_file() else None for p in home.rglob("*")}


def _run_case(console: Path, root: Path, home: Path, *, populated: bool) -> None:
    before = _snapshot(home)
    args = ["doctor", "reliability", "--home", str(root), "--guard-home", str(home)]
    raw: list[str] = []
    for argv in (args, [*args, "--json"]):
        actual = subprocess.check_output([sys.executable, "-I", str(console), *argv], cwd=root, text=True, timeout=20)
        observed = _observe(console, argv, home)
        if "--json" in argv:
            assert _stable_json(actual) == _stable_json(observed)
        else:
            # These are distinct live inventories. Compare everything except
            # the validated process sample; fixture-backed output stays exact.
            assert _stable_text(actual) == _stable_text(observed)
        raw.append(actual)
    text, encoded = raw
    report = _stable_json(encoded)
    total = int(populated)
    assert f"Daemon starts: {total}\n" in text
    assert f"Failed launches: {total}" in text and "Repairs run: 0\n" in text
    assert ("  sample-launch  1\n" in text) is populated
    launches = cast(dict[str, object], report["failed_launches"])
    assert launches["total"] == total and launches["by_code"] == ({"sample-launch": 1} if populated else {})
    assert cast(dict[str, int], report["repairs"])["total"] == 0
    assert sum(cast(dict[str, int], report["ready_per_day"]).values()) == total
    assert _snapshot(home) == before


def _record(path: Path, value: dict[str, object]) -> None:
    path.parent.mkdir(mode=0o700)
    _ = path.write_text(json.dumps(value) + "\n", encoding="utf-8")
    path.chmod(0o600)


def main(wheel: Path) -> None:
    assert sys.flags.isolated and sys.prefix != sys.base_prefix and "HOL_GUARD_NATIVE_BINARY" not in os.environ
    assert os.environ.get("HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY") == "1"
    with TemporaryDirectory(prefix="guard-installed-doctor-reliability-") as scratch:
        root = Path(scratch).resolve()
        with patch.dict(os.environ, {"HOME": str(root), "XDG_CACHE_HOME": str(root / "cache")}):
            console = _installed_console(wheel)
            empty, seeded = root / "empty", root / "seeded"
            empty.mkdir(mode=0o700)
            seeded.mkdir(mode=0o700)
            instant = time.time_ns() - 60 * 10**9
            _record(
                seeded / "daemon-lifecycle" / f"{instant:020}-0000000041-0000000000000029.json",
                {"event": "ready", "pid": 41, "recorded_at_ns": instant, "version": 1},
            )
            _record(seeded / "logs" / "runtime-failures.jsonl", {"code": "sample-launch", "recorded_at_ns": instant})
            _run_case(console, root, empty, populated=False)
            _run_case(console, root, seeded, populated=True)
    print("Installed doctor reliability: absent and seeded reports used native text and JSON without changing state.")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
