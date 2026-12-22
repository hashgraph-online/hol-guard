"""What a command can and cannot do from inside the real Linux box."""

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime.restricted_pytest import run_restricted_pytest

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


def test_inside_the_real_box() -> None:
    if sys.platform != "linux" or shutil.which("bwrap") is None:
        # The CI step that provisions bubblewrap sets this, so it cannot skip there.
        assert not os.environ.get("HOL_GUARD_REQUIRE_LINUX_BOX"), "bubblewrap is missing"
        pytest.skip("requires the Linux bubblewrap backend")
    assert os.getuid() != 0, "the box must be proven for an unprivileged caller"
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
        result = run_restricted_pytest(
            [*command, str(source), "-q"],
            workspace=workspace,
            cwd=project,
            timeout_seconds=60,
            read_only_workspace=True,
        )
        assert result == 0
