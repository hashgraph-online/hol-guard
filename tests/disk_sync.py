"""Keep the suite from waiting for a physical disk.

Guard flushes files it must not lose in a power cut. A test cannot observe that
flush: every reader in the run sees the same page cache with or without it. The
catalog fixtures alone ask for about twenty thousand flushes per process, which
takes minutes on a hosted runner's disk.

A test that is about flushing replaces ``os.fsync`` itself and still sees every
call. Helper processes and the native runtime keep the real one.
"""

from __future__ import annotations

import os
from typing import Protocol

# Bound now, because tests replace ``os.fstat`` to simulate a file that changed
# and count the calls the code under test makes.
_descriptor_status = os.fstat


class _HasDescriptor(Protocol):
    def fileno(self) -> int: ...


def checked_without_flushing(descriptor: int | _HasDescriptor) -> None:
    """Fail for a closed or invalid descriptor as ``os.fsync`` does, but do not wait."""
    _descriptor_status(descriptor if isinstance(descriptor, int) else descriptor.fileno())


def skip_disk_flushes() -> None:
    os.fsync = checked_without_flushing
