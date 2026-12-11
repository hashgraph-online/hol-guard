from __future__ import annotations

import base64
import csv
import hashlib
import inspect
import io
import json
import os
import stat
import subprocess
import zipfile
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

import scripts.build_native_hol_guard_wheel as wheel_builder
import scripts.native_slo_session as native_slo_session
from ci.guard_daemon_harness import GuardDaemonServer
from ci.native_daemon_harness import NativeGuardDaemon
from scripts.build_native_hol_guard_wheel import NativeWheelError, build_native_wheel
from scripts.native_slo_session import AdapterSession

_VERSION = "3.0.0a7"
_SOURCE_SHA = "a" * 40
_RULE_DIGEST = "b" * 64
_PLATFORM_TAG = "manylinux_2_28_x86_64"
_TARGET = "x86_64-unknown-linux-gnu"
_NATIVE_PROGRAM_PATH = "codex_plugin_scanner/guard/contracts/data/extensions/native-command-program.v1.json"


class _DaemonStub(GuardDaemonServer):
    """Typed daemon shell for lifecycle tests without starting a server."""

    def __init__(
        self,
        server: SimpleNamespace,
        on_stop: Callable[[], None] | None = None,
        *,
        process_exited: bool = True,
        hosts_retired: bool = True,
    ) -> None:
        self._server = server
        self._on_stop = on_stop
        self._process_exited = process_exited
        self._retire_hosts = hosts_retired
        self._daemon = cast(NativeGuardDaemon, SimpleNamespace(_process=object()))
        self._hosts_retired = False

    def stop(self) -> None:
        if self._on_stop is not None:
            self._on_stop()
        if self._process_exited:
            self._daemon._process = None
        self._hosts_retired = self._retire_hosts


class _TemporaryDirectoryStub:
    """Record whether cleanup removes or preserves the private fixture state."""

    def __init__(self, events: list[str]) -> None:
        self._events = events
        self._finalizer = SimpleNamespace(detach=lambda: events.append("detach"))

    def cleanup(self) -> None:
        self._events.append("cleanup")


@pytest.fixture(autouse=True)
def _stub_runtime_capabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        del kwargs
        payload = {
            "protocol_version": 1,
            "runtime_version": _VERSION,
            "rule_digest": _RULE_DIGEST,
            "build_sha": _SOURCE_SHA,
        }
        return subprocess.CompletedProcess(
            args,
            0,
            stdout=json.dumps(payload, separators=(",", ":")).encode(),
            stderr=b"",
        )

    monkeypatch.setattr(wheel_builder.subprocess, "run", fake_run)


def _write_source_wheel(
    tmp_path: Path,
    *,
    version: str = _VERSION,
    unsafe_name: str | None = None,
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    path = tmp_path / f"hol_guard-{version}-py3-none-any.whl"
    dist_info = f"hol_guard-{version}.dist-info"
    entries = {
        "codex_plugin_scanner/__init__.py": b"__version__ = 'fixture'\n",
        f"{dist_info}/METADATA": (f"Metadata-Version: 2.4\nName: hol-guard\nVersion: {version}\n\n").encode(),
        f"{dist_info}/WHEEL": (b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
        f"{dist_info}/RECORD": b"",
    }
    if unsafe_name is not None:
        entries[unsafe_name] = b"unsafe"
    if extra_entries is not None:
        entries.update(extra_entries)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return path


def _write_runtime(tmp_path: Path) -> Path:
    path = tmp_path / "hol-guard-runtime"
    path.write_bytes(b"native-runtime-fixture-v1")
    path.chmod(0o755)
    return path


def _write_packaged_program_wheel(tmp_path: Path) -> Path:
    return _write_source_wheel(
        tmp_path,
        extra_entries={
            _NATIVE_PROGRAM_PATH: json.dumps({"program_digest": _RULE_DIGEST}, separators=(",", ":")).encode()
        },
    )


def _record_digest(content: bytes) -> str:
    encoded = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
    return f"sha256={encoded}"


def _build(
    tmp_path: Path,
    *,
    wheel: Path | None = None,
    runtime: Path | None = None,
    implementation_digest: str | None = None,
    base_program_digest: str | None = None,
    max_runtime_bytes: int | None = None,
) -> Path:
    if wheel is None and implementation_digest is not None:
        wheel = _write_packaged_program_wheel(tmp_path)
    return build_native_wheel(
        source_wheel=wheel or _write_source_wheel(tmp_path),
        runtime=runtime or _write_runtime(tmp_path),
        output_dir=tmp_path / "native",
        version=_VERSION,
        platform_tag=_PLATFORM_TAG,
        target=_TARGET,
        source_sha=_SOURCE_SHA,
        rule_digest=_RULE_DIGEST,
        implementation_digest=implementation_digest,
        base_program_digest=base_program_digest,
        **({} if max_runtime_bytes is None else {"max_runtime_bytes": max_runtime_bytes}),
    )


def test_stop_native_resident_closes_clients_after_verified_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []

    monkeypatch.setattr(native_slo_session, "_resident_state_may_exist", lambda _state_dir: True)

    def fake_run(*_args: object, **_kwargs: object) -> SimpleNamespace:
        events.append("stop")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(native_slo_session.subprocess, "run", fake_run)
    monkeypatch.setattr(
        native_slo_session,
        "close_native_resident_clients",
        lambda _guard_home: events.append("close") or True,
    )

    assert native_slo_session.stop_native_resident(tmp_path / "runtime", tmp_path / "home")
    assert events == ["stop", "close"]


def test_stop_native_resident_retries_one_transient_unavailable_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts: list[str] = []

    monkeypatch.setattr(native_slo_session, "_resident_state_may_exist", lambda _state_dir: True)

    def fake_run(*_args: object, **_kwargs: object) -> SimpleNamespace:
        attempts.append("stop")
        if len(attempts) == 1:
            return SimpleNamespace(
                returncode=1,
                stderr=b"native_resident_stop_unavailable:owner_lock=busy",
            )
        return SimpleNamespace(returncode=0, stderr=b"")

    monkeypatch.setattr(native_slo_session.subprocess, "run", fake_run)
    monkeypatch.setattr(native_slo_session.time, "sleep", lambda _seconds: attempts.append("backoff"))
    monkeypatch.setattr(
        native_slo_session,
        "close_native_resident_clients",
        lambda _guard_home: attempts.append("close") or True,
    )

    result = native_slo_session.stop_native_resident(tmp_path / "runtime", tmp_path / "home")

    assert result
    assert attempts == ["stop", "backoff", "stop", "close"]
    assert result.diagnostic["status"] == "contained"


@pytest.mark.parametrize(
    ("process_exited", "hosts_retired", "expected"),
    [(True, True, "cleanup"), (False, True, "detach"), (True, False, "detach")],
)
def test_adapter_session_close_quiesces_daemon_before_resident_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    process_exited: bool,
    hosts_retired: bool,
    expected: str,
) -> None:
    events: list[str] = []
    daemon = SimpleNamespace(
        active_hook_requests=0,
    )
    session = object.__new__(AdapterSession)
    session._connection = None
    session.daemon = _DaemonStub(
        daemon, lambda: events.append("daemon-stop"), process_exited=process_exited, hosts_retired=hosts_retired
    )
    session.runtime = tmp_path / "runtime"
    session.guard_home = tmp_path / "home"
    session.temporary = _TemporaryDirectoryStub(events)

    monkeypatch.setattr(AdapterSession, "stop_resident", lambda _session: events.append("resident-stop") or True)
    monkeypatch.setattr(
        native_slo_session,
        "stop_native_resident",
        lambda _runtime, _guard_home, **_kwargs: (
            events.append("stale-stop") or native_slo_session.NativeStopResult(True, {"status": "contained"})
        ),
    )

    session.close()
    assert session.daemon_stop_contained is (process_exited and hosts_retired)
    assert events == ["daemon-stop", "resident-stop", "stale-stop", expected]


def test_adapter_session_close_preserves_failed_stop_diagnostic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    daemon = SimpleNamespace(
        active_hook_requests=0,
    )
    session = object.__new__(AdapterSession)
    session._connection = None
    session.daemon = _DaemonStub(daemon, lambda: events.append("daemon-stop"))
    session.runtime = tmp_path / "runtime"
    session.guard_home = tmp_path / "home"
    session.temporary = _TemporaryDirectoryStub(events)

    def failed_stop(current: AdapterSession) -> bool:
        current.last_stop_diagnostic = {"status": "failed", "error": "native_resident_owner_busy"}
        events.append("resident-stop")
        return False

    monkeypatch.setattr(AdapterSession, "stop_resident", failed_stop)
    monkeypatch.setattr(
        native_slo_session,
        "stop_native_resident",
        lambda _runtime, _guard_home, **_kwargs: native_slo_session.NativeStopResult(True, {"status": "contained"}),
    )

    session.close()
    assert session.last_stop_diagnostic["status"] == "failed"
    assert events == ["daemon-stop", "resident-stop", "cleanup"]


def test_adapter_session_close_prefers_final_failed_stop_diagnostic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    session = object.__new__(AdapterSession)
    session._connection = None
    session.daemon = _DaemonStub(
        SimpleNamespace(active_hook_requests=0),
        lambda: events.append("daemon-stop"),
    )
    session.runtime = tmp_path / "runtime"
    session.guard_home = tmp_path / "home"
    session.temporary = _TemporaryDirectoryStub(events)

    def contained_stop(current: AdapterSession) -> bool:
        current.last_stop_diagnostic = {"status": "contained"}
        events.append("resident-stop")
        return True

    monkeypatch.setattr(AdapterSession, "stop_resident", contained_stop)
    monkeypatch.setattr(
        native_slo_session,
        "stop_native_resident",
        lambda _runtime, _guard_home, **_kwargs: native_slo_session.NativeStopResult(
            False,
            {"status": "failed", "error": "native_resident_marker_busy"},
        ),
    )

    monkeypatch.setattr(
        native_slo_session,
        "recover_failed_stop",
        lambda _home: {"attempted": True, "contained": False},
    )

    session.close()
    assert session.last_stop_diagnostic == {
        "status": "failed",
        "error": "native_resident_marker_busy",
    }
    assert events == ["daemon-stop", "resident-stop", "detach"]


def _set_runtime_capabilities(
    monkeypatch: pytest.MonkeyPatch,
    *,
    protocol_version: int = 1,
    runtime_version: str = _VERSION,
    rule_digest: str = _RULE_DIGEST,
    build_sha: str = _SOURCE_SHA,
) -> None:
    def fake_run(args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        del kwargs
        payload = {
            "protocol_version": protocol_version,
            "runtime_version": runtime_version,
            "rule_digest": rule_digest,
            "build_sha": build_sha,
        }
        return subprocess.CompletedProcess(
            args,
            0,
            stdout=json.dumps(payload, separators=(",", ":")).encode(),
            stderr=b"",
        )

    monkeypatch.setattr(wheel_builder.subprocess, "run", fake_run)


def test_native_wheel_injects_runtime_manifest_and_valid_record(tmp_path: Path) -> None:
    output = _build(tmp_path)
    assert output.name == f"hol_guard-{_VERSION}-py3-none-{_PLATFORM_TAG}.whl"

    with zipfile.ZipFile(output) as archive:
        names = set(archive.namelist())
        runtime_path = "codex_plugin_scanner/_native/hol-guard-runtime"
        manifest_path = "codex_plugin_scanner/_native/runtime-manifest.json"
        wheel_path = f"hol_guard-{_VERSION}.dist-info/WHEEL"
        record_path = f"hol_guard-{_VERSION}.dist-info/RECORD"
        assert runtime_path in names
        assert manifest_path in names

        wheel_text = archive.read(wheel_path).decode()
        assert "Root-Is-Purelib: false" in wheel_text
        assert f"Tag: py3-none-{_PLATFORM_TAG}" in wheel_text
        assert "Tag: py3-none-any" not in wheel_text

        runtime_bytes = archive.read(runtime_path)
        manifest = json.loads(archive.read(manifest_path))
        assert manifest == {
            "package_version": _VERSION,
            "platform_tag": _PLATFORM_TAG,
            "protocol_version": 1,
            "rule_digest": _RULE_DIGEST,
            "runtime_sha256": hashlib.sha256(runtime_bytes).hexdigest(),
            "runtime_size": len(runtime_bytes),
            "schema": "hol-guard-native-runtime.v1",
            "source_sha": _SOURCE_SHA,
            "target": _TARGET,
        }
        runtime_mode = stat.S_IMODE(archive.getinfo(runtime_path).external_attr >> 16)
        assert runtime_mode == 0o755

        rows = list(csv.reader(io.StringIO(archive.read(record_path).decode())))
        by_name = {row[0]: row[1:] for row in rows}
        assert by_name[record_path] == ["", ""]
        for name in names - {record_path}:
            content = archive.read(name)
            assert by_name[name] == [_record_digest(content), str(len(content))]


def test_native_wheel_injects_verified_source_compiler_manifest(tmp_path: Path) -> None:
    implementation_digest = "c" * 64
    base_program_digest = _RULE_DIGEST
    runtime = _write_runtime(tmp_path)
    output = _build(
        tmp_path,
        runtime=runtime,
        implementation_digest=implementation_digest,
        base_program_digest=base_program_digest,
    )

    with zipfile.ZipFile(output) as archive:
        # The runtime hosts the source compiler, so the wheel ships no second
        # executable and the manifest binds the compiler to the runtime bytes.
        assert "codex_plugin_scanner/_native/guard-command-source" not in archive.namelist()
        manifest_path = "codex_plugin_scanner/_native/source-compiler-manifest.json"
        assert json.loads(archive.read(manifest_path)) == {
            "compiler_sha256": hashlib.sha256(runtime.read_bytes()).hexdigest(),
            "compiler_size": runtime.stat().st_size,
            "executable": "hol-guard-runtime",
            "base_program_digest": base_program_digest,
            "implementation_digest": implementation_digest,
            "package_version": _VERSION,
            "platform_tag": _PLATFORM_TAG,
            "protocol_version": 1,
            "schema": "hol-guard-native-source-compiler.v2",
            "source_sha": _SOURCE_SHA,
            "target": _TARGET,
        }
        manifest_mode = stat.S_IMODE(archive.getinfo(manifest_path).external_attr >> 16)
        assert manifest_mode == 0o644


def test_native_wheel_requires_source_compiler_identity_pair(tmp_path: Path) -> None:
    with pytest.raises(NativeWheelError, match="supplied together"):
        _build(tmp_path, implementation_digest="c" * 64)
    with pytest.raises(NativeWheelError, match="supplied together"):
        _build(tmp_path, base_program_digest=_RULE_DIGEST)


def test_native_wheel_rejects_source_compiler_program_identity_mismatch(tmp_path: Path) -> None:
    with pytest.raises(NativeWheelError, match="match the packaged native command program"):
        _build(
            tmp_path,
            implementation_digest="c" * 64,
            base_program_digest="d" * 64,
        )


def test_native_wheel_requires_packaged_program_for_source_compiler(tmp_path: Path) -> None:
    with pytest.raises(NativeWheelError, match="missing the packaged native command program"):
        _build(
            tmp_path,
            wheel=_write_source_wheel(tmp_path),
            implementation_digest="c" * 64,
            base_program_digest=_RULE_DIGEST,
        )


def test_builder_does_not_modify_source_wheel(tmp_path: Path) -> None:
    wheel = _write_source_wheel(tmp_path)
    before = hashlib.sha256(wheel.read_bytes()).hexdigest()
    _ = _build(tmp_path, wheel=wheel)
    assert hashlib.sha256(wheel.read_bytes()).hexdigest() == before


def test_builder_refuses_plugin_scanner_artifact(tmp_path: Path) -> None:
    wheel = _write_source_wheel(tmp_path)
    scanner_wheel = wheel.with_name(f"plugin_scanner-{_VERSION}-py3-none-any.whl")
    wheel.rename(scanner_wheel)
    with pytest.raises(NativeWheelError, match="expected pure hol-guard wheel"):
        _build(tmp_path, wheel=scanner_wheel)


def test_builder_rejects_archive_path_traversal(tmp_path: Path) -> None:
    wheel = _write_source_wheel(tmp_path, unsafe_name="../escaped")
    with pytest.raises(NativeWheelError, match="unsafe path"):
        _build(tmp_path, wheel=wheel)


def test_builder_rejects_noncanonical_archive_path(tmp_path: Path) -> None:
    wheel = _write_source_wheel(tmp_path, unsafe_name="codex_plugin_scanner//payload.py")
    with pytest.raises(NativeWheelError, match="unsafe path"):
        _build(tmp_path, wheel=wheel)


def test_builder_rejects_casefold_archive_collision(tmp_path: Path) -> None:
    wheel = _write_source_wheel(
        tmp_path,
        extra_entries={"pkg/File.py": b"one", "pkg/file.py": b"two"},
    )
    with pytest.raises(NativeWheelError, match="canonical path collision"):
        _build(tmp_path, wheel=wheel)


def test_builder_rejects_oversized_archive_entry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wheel_builder, "_MAX_SOURCE_ENTRY_BYTES", 256)
    wheel = _write_source_wheel(
        tmp_path,
        extra_entries={"pkg/oversized.bin": b"x" * 257},
    )
    with pytest.raises(NativeWheelError, match="entry is too large"):
        _build(tmp_path, wheel=wheel)


def test_builder_rejects_source_version_mismatch(tmp_path: Path) -> None:
    wheel = _write_source_wheel(tmp_path, version="3.0.0a6")
    with pytest.raises(NativeWheelError, match="expected pure hol-guard wheel"):
        _build(tmp_path, wheel=wheel)


def test_builder_refuses_overwrite_without_changing_existing_output(tmp_path: Path) -> None:
    wheel = _write_source_wheel(tmp_path)
    runtime = _write_runtime(tmp_path)
    output = _build(tmp_path, wheel=wheel, runtime=runtime)
    before = output.read_bytes()
    with pytest.raises(NativeWheelError, match="refusing to overwrite"):
        _build(tmp_path, wheel=wheel, runtime=runtime)
    assert output.read_bytes() == before


def test_builder_rejects_runtime_rule_digest_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_runtime_capabilities(monkeypatch, rule_digest="c" * 64)
    with pytest.raises(NativeWheelError, match="rule digest"):
        _build(tmp_path)


def test_builder_rejects_runtime_build_sha_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_runtime_capabilities(monkeypatch, build_sha="d" * 40)
    with pytest.raises(NativeWheelError, match="build SHA"):
        _build(tmp_path)


def test_builder_rejects_runtime_version_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_runtime_capabilities(monkeypatch, runtime_version="3.0.0a6")
    with pytest.raises(NativeWheelError, match="package version"):
        _build(tmp_path)


def test_builder_rejects_runtime_protocol_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_runtime_capabilities(monkeypatch, protocol_version=2)
    with pytest.raises(NativeWheelError, match="protocol version"):
        _build(tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="symlink fixture uses POSIX executable semantics")
def test_builder_rejects_symlink_runtime(tmp_path: Path) -> None:
    target = _write_runtime(tmp_path)
    link = tmp_path / "runtime-link"
    link.symlink_to(target)
    with pytest.raises(NativeWheelError, match="regular non-symlink"):
        _build(tmp_path, runtime=link)


def test_builder_keeps_the_shipped_runtime_bound_by_default() -> None:
    default = inspect.signature(build_native_wheel).parameters["max_runtime_bytes"].default
    assert default == wheel_builder._MAX_RUNTIME_BYTES == 192 * 1024 * 1024


def test_builder_reports_the_runtime_size_it_refused(tmp_path: Path) -> None:
    runtime = _write_runtime(tmp_path)
    size = runtime.stat().st_size
    with pytest.raises(NativeWheelError, match=f"runtime size {size} is outside the accepted bound of 8 bytes"):
        _build(tmp_path, runtime=runtime, max_runtime_bytes=8)


def test_builder_accepts_a_runtime_within_a_raised_bound(tmp_path: Path) -> None:
    runtime = _write_runtime(tmp_path)
    output = _build(tmp_path, runtime=runtime, max_runtime_bytes=runtime.stat().st_size)
    assert output.is_file()
    with zipfile.ZipFile(output) as archive:
        assert archive.read(f"{wheel_builder._NATIVE_DIR}/hol-guard-runtime") == runtime.read_bytes()


@pytest.mark.parametrize("bound", [0, -1, wheel_builder._MAX_UNPUBLISHED_RUNTIME_BYTES + 1])
def test_builder_rejects_a_runtime_bound_outside_the_accepted_range(tmp_path: Path, bound: int) -> None:
    with pytest.raises(NativeWheelError, match="runtime bound must be between"):
        _build(tmp_path, max_runtime_bytes=bound)


def test_builder_cli_carries_the_runtime_bound_through(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = _write_runtime(tmp_path)
    wheel = _write_source_wheel(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        [
            "build_native_hol_guard_wheel.py",
            "--wheel",
            str(wheel),
            "--runtime",
            str(runtime),
            "--output-dir",
            str(tmp_path / "native"),
            "--version",
            _VERSION,
            "--platform-tag",
            _PLATFORM_TAG,
            "--target",
            _TARGET,
            "--source-sha",
            _SOURCE_SHA,
            "--rule-digest",
            _RULE_DIGEST,
            "--max-runtime-bytes",
            "8",
        ],
    )
    with pytest.raises(NativeWheelError, match="is outside the accepted bound of 8 bytes"):
        wheel_builder.main()
