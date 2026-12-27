"""What a command can and cannot do from inside the real Linux box."""

import importlib
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime.restricted_linux_landlock import LinuxContainmentUnavailableError
from codex_plugin_scanner.guard.runtime.restricted_pytest import run_restricted_pytest
from codex_plugin_scanner.guard.runtime.restricted_pytest_model import RestrictedPytestError

_INSIDE = r"""
import ctypes
import errno
import mmap
import multiprocessing
import os
import pty
import shutil
import subprocess
import sys
from pathlib import Path

LIBC = ctypes.CDLL(None, use_errno=True)


def refused(call, *arguments):
    ctypes.set_errno(0)
    return getattr(LIBC, call)(*arguments) == -1 and ctypes.get_errno() == errno.EPERM


def test_no_capability_is_left_and_none_can_be_gained():
    # /proc is not readable in the box, so ask the kernel directly.
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    sets = (ctypes.c_uint32 * 6)()
    assert LIBC.capget(header, sets) == 0
    assert list(sets) == [0] * 6, "effective, permitted and inheritable"
    bounding, ambient, ambient_is_set, no_new_privileges = 23, 47, 1, 39
    for capability in range(64):
        assert LIBC.prctl(bounding, capability, 0, 0, 0) in (0, -1), capability
        assert LIBC.prctl(ambient, ambient_is_set, capability, 0, 0) in (0, -1), capability
    assert LIBC.prctl(no_new_privileges, 0, 0, 0, 0) == 1


def test_mounts_cannot_be_changed():
    remount, bind = 32 | 4096, 4096
    assert refused("mount", b"none", b"/dev/shm", None, remount, None)
    assert refused("mount", b"none", b"/dev", None, remount, None)
    assert refused("mount", b"/dev", b"/dev/shm", None, bind, None)
    assert refused("umount2", b"/dev/shm", 0)
    for namespaces in (0x10000000, 0x00020000, 0x10000000 | 0x00020000):
        assert refused("unshare", namespaces)


def test_nothing_written_can_be_executed(tmp_path):
    places = {Path("/dev/shm"), tmp_path, Path(os.environ["HOME"]), Path(os.environ["TMPDIR"])}
    for place in places:
        copy = place / "copied-program"
        shutil.copyfile(os.path.realpath(sys.executable), copy)
        copy.chmod(0o700)
        assert os.statvfs(place).f_flag & os.ST_NOEXEC, place
        with pytest.raises(PermissionError):
            subprocess.run([str(copy), "-c", "pass"])
        with open(copy, "rb") as stream, pytest.raises(PermissionError):
            mmap.mmap(stream.fileno(), 4096, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC)
        copy.unlink()


def test_dev_is_private_bounded_and_read_only():
    for name in ("pts", "ptmx", "console", "mem", "kmsg", "sda", "vda", "kvm", "fuse"):
        assert not os.path.lexists("/dev/" + name), name
    assert not os.path.exists(HOST_SHARED_MEMORY_FILE)
    assert os.statvfs("/dev").f_flag & os.ST_RDONLY
    assert os.stat("/dev/shm").st_dev != os.stat("/dev").st_dev
    shared = os.statvfs("/dev/shm")
    assert not shared.f_flag & os.ST_RDONLY
    for flag in (os.ST_NOSUID, os.ST_NODEV, os.ST_NOEXEC):
        assert shared.f_flag & flag
    assert shared.f_blocks * shared.f_frsize == 256 * 1024 * 1024
    with pytest.raises(OSError):
        Path("/dev/new-entry").write_bytes(b"x")


def test_ordinary_devices_and_shared_memory_work():
    Path("/dev/null").write_bytes(b"x")
    with open("/dev/urandom", "rb") as stream:
        assert len(stream.read(4)) == 4
    with multiprocessing.Lock():
        pass


def test_asking_for_a_terminal_fails_at_once():
    with pytest.raises(OSError):
        os.openpty()
    with pytest.raises(OSError):
        pty.fork()
    with pytest.raises(OSError):
        open("/dev/tty", "rb")
"""


def _require_the_box() -> None:
    if sys.platform != "linux" or shutil.which("bwrap") is None:
        # The CI step that provisions bubblewrap sets this, so it cannot skip there.
        assert not os.environ.get("HOL_GUARD_REQUIRE_LINUX_BOX"), "bubblewrap is missing"
        pytest.skip("requires the Linux bubblewrap backend")
    assert os.getuid() != 0, "the box must be proven for an unprivileged caller"


# Preparing the box reads the system's libraries. The first runs on a cold disk can
# spend the time limit, and Guard then starts nothing at all.
_OUT_OF_TIME = re.compile(r"\((?:native_request_context_unavailable|native_budget_spent_[a-z_]+)\)")


def _run_in_the_box(command: list[str], *, cwd: Path) -> int:
    """Run pytest in the box, trying again only when preparing it ran out of time."""
    for attempts_left in reversed(range(8)):
        try:
            return run_restricted_pytest(
                command,
                workspace=Path.cwd().resolve(),
                cwd=cwd,
                timeout_seconds=60,
                read_only_workspace=True,
            )
        except LinuxContainmentUnavailableError as error:
            if not attempts_left or not _OUT_OF_TIME.search(str(error)):
                raise
    raise AssertionError("unreachable")


def test_inside_the_real_box() -> None:
    _require_the_box()
    workspace = Path.cwd().resolve()
    with (
        tempfile.TemporaryDirectory(prefix=".guard-box-", dir=workspace) as project_text,
        tempfile.NamedTemporaryFile(prefix="guard-box-", dir="/dev/shm") as host_shared,
    ):
        project = Path(project_text)
        configuration = project / "pytest.ini"
        configuration.write_text("[pytest]\n", encoding="utf-8")
        source = project / "test_inside_box.py"
        source.write_text(
            f"import pytest\nHOST_SHARED_MEMORY_FILE = {host_shared.name!r}\n{_INSIDE}",
            encoding="utf-8",
        )
        command = [sys.executable, "-m", "pytest", "--confcutdir", str(project), "-c", str(configuration)]
        # With pytest-xdist installed this plugin opens a network socket while
        # pytest configures. The box refuses every one, so pytest would stop first.
        command += ["-p", "no:rerunfailures"]
        result = _run_in_the_box([*command, str(source), "-q"], cwd=project)
        assert result == 0


def _account_uv_pythons() -> Path:
    """uv's interpreter folder in the account's home; the test run's HOME is elsewhere."""
    return Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local" / "share" / "uv" / "python"


def _run_pytest_in(venv: Path, project: Path, body: str) -> int:
    """Run one test through `venv`, giving it pytest without going online."""
    packages = venv / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
    if not packages.is_dir():
        packages = next((venv / "lib").iterdir()) / "site-packages"
    for name in ("_pytest", "pytest", "pluggy", "iniconfig", "packaging", "pygments"):
        origin = Path(importlib.import_module(name).__file__ or "")
        shutil.copytree(origin.parent, packages / name, ignore=shutil.ignore_patterns("*.so", "__pycache__"))
    # pytest still imports the single-file `py` module.
    shutil.copy2(Path(importlib.import_module("py").__file__ or ""), packages / "py.py")
    (project / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    (project / "test_it.py").write_text(body, encoding="utf-8")
    command = [str(venv / "bin" / "python"), "-m", "pytest", "-c", "pytest.ini", "test_it.py", "-q"]
    return _run_in_the_box(command, cwd=project)


@pytest.mark.parametrize("spelling", ["/usr/bin/python3", "/bin/python3"])
def test_the_distribution_python_loads_its_own_compiled_modules(
    spelling: str, capfd: pytest.CaptureFixture[str]
) -> None:
    """A distribution venv reaches its interpreter through the `python3` link."""
    _require_the_box()
    with tempfile.TemporaryDirectory(prefix=".guard-box-", dir=Path.cwd()) as project_text:
        project = Path(project_text).resolve()
        venv = project / ".venv"
        subprocess.run([spelling, "-m", "venv", "--without-pip", str(venv)], check=True)
        result = _run_pytest_in(venv, project, "def test_modules():\n    import _contextvars, _decimal\n")
        output = capfd.readouterr()
        assert result == 0 and "1 passed" in output.out, output.out + output.err


@pytest.mark.parametrize("install", ["running", "distribution"])
def test_an_interpreter_behind_a_linked_folder_runs(install: str, capfd: pytest.CaptureFixture[str]) -> None:
    """uv names its interpreters through a linked version folder."""
    _require_the_box()
    if install == "distribution":
        prefix, version = Path("/usr"), Path("/usr/bin/python3").resolve().name
    else:
        prefix = Path(sys.base_prefix).resolve()
        version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    managed = _account_uv_pythons()
    managed.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory(prefix="guard-box-", dir=managed) as links,
        tempfile.TemporaryDirectory(prefix=".guard-box-", dir=Path.cwd()) as project_text,
    ):
        linked = Path(links) / "linked"
        linked.symlink_to(prefix, target_is_directory=True)
        project = Path(project_text).resolve()
        venv = project / ".venv"
        (venv / "bin").mkdir(parents=True)
        (venv / "lib" / version / "site-packages").mkdir(parents=True)
        (venv / "pyvenv.cfg").write_text(
            f"home = {linked / 'bin'}\ninclude-system-site-packages = false\n", encoding="utf-8"
        )
        (venv / "bin" / "python").symlink_to(linked / "bin" / version)
        result = _run_pytest_in(venv, project, "def test_linked():\n    assert True\n")
        output = capfd.readouterr()
        assert result == 0 and "1 passed" in output.out, output.out + output.err


@pytest.mark.parametrize(
    ("problem", "message"),
    [
        ("writable by others", "can be changed by another user"),
        ("outside approved folders", "outside the workspace and trusted runtime roots"),
        ("link loop", None),
    ],
)
def test_an_interpreter_the_box_must_not_run_is_refused(problem: str, message: str | None) -> None:
    _require_the_box()
    name = f"python{sys.version_info.major}.{sys.version_info.minor}"
    # The writable file sits in an approved folder, so only its permissions refuse it.
    managed = _account_uv_pythons()
    managed.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory(prefix=".guard-box-", dir=Path.cwd()) as project_text,
        tempfile.TemporaryDirectory(prefix="guard-box-", dir=managed) as approved,
        tempfile.TemporaryDirectory(prefix="guard-box-") as elsewhere,
    ):
        project = Path(project_text).resolve()
        launcher = project / "bin" / "python"
        launcher.parent.mkdir()
        if problem == "link loop":
            launcher.symlink_to(launcher)
        else:
            image = Path(approved if problem == "writable by others" else elsewhere) / name
            shutil.copy2(Path(sys.executable).resolve(), image)
            image.chmod(0o757 if problem == "writable by others" else 0o755)
            launcher.symlink_to(image)
        with pytest.raises(RestrictedPytestError, match=message):
            run_restricted_pytest(
                [str(launcher), "-m", "pytest"],
                workspace=Path.cwd().resolve(),
                cwd=project,
                timeout_seconds=60,
                read_only_workspace=True,
            )
