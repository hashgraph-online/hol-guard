"""Offer a Desktop Core update only once its signed build can be downloaded.

A release's wheel reaches PyPI, and its tag exists, before the separate Core
build that Guard Desktop installs is uploaded: minutes for an alpha, more than
an hour for some stable releases. Until that upload lands, the version is a
real release but not one this app can install, so it is not offered yet.
"""

from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable

from ..mdm.contracts import ManagedNetworkPolicy
from ..mdm.network import ManagedNetworkError, managed_urlopen
from .update_desktop_core import DesktopCoreUpdateError, core_build_url

# A published build is immutable. A missing one is asked about again soon,
# because its upload normally follows within minutes.
_RECHECK_SECONDS = 60.0
_LOOKUP_TIMEOUT_SECONDS = 5.0
_MAX_REMEMBERED_VERSIONS = 64
MAX_CORE_BUILD_LOOKUPS = 3

VersionCheck = dict[str, object]
CoreBuildLookup = Callable[[str], bool | None]

_lock = threading.Lock()
_answers: dict[str, tuple[bool | None, float]] = {}


def lookup_core_build(version: str, network_policy: ManagedNetworkPolicy | None) -> bool | None:
    """Ask whether this platform's Core build of ``version`` is uploaded.

    True when it is, False when the release has no such file yet, and None
    when the answer could not be learned.
    """

    try:
        url = core_build_url(version)
    except DesktopCoreUpdateError:
        return None
    if url is None:
        return None
    request = urllib.request.Request(url, headers={"User-Agent": "HOL-Guard-Core-Updater"}, method="HEAD")
    try:
        with managed_urlopen(request, timeout=_LOOKUP_TIMEOUT_SECONDS, policy=network_policy):
            return True
    except urllib.error.HTTPError as error:
        with error:
            return False if error.code == 404 else None
    except (ManagedNetworkError, OSError, TimeoutError, urllib.error.URLError):
        return None


def core_build_checker(network_policy: ManagedNetworkPolicy | None) -> CoreBuildLookup:
    """Build a lookup that remembers its answers for the life of the process."""

    def is_published(version: str) -> bool | None:
        now = time.monotonic()
        with _lock:
            remembered = _answers.get(version)
        if remembered is not None and (remembered[0] is True or now - remembered[1] < _RECHECK_SECONDS):
            return remembered[0]
        answer = lookup_core_build(version, network_policy)
        with _lock:
            _ = _answers.pop(version, None)
            _answers[version] = (answer, time.monotonic())
            while len(_answers) > _MAX_REMEMBERED_VERSIONS:
                del _answers[next(iter(_answers))]
        return answer

    return is_published


def forget_core_build_answers() -> None:
    """Drop every remembered answer (tests and fresh starts)."""

    with _lock:
        _answers.clear()


def newest_published_offer(
    current_version: str,
    version_check: VersionCheck,
    candidates: list[str],
    *,
    refine: Callable[[VersionCheck, list[str]], VersionCheck],
    is_published: CoreBuildLookup,
) -> VersionCheck:
    """Refine ``version_check`` to the newest version whose Core build is uploaded.

    A version is passed over only when its build is known to be missing. When
    that cannot be learned the offer stands: applying it verifies the build and
    names the failure, while hiding it could hold back a security update.
    """

    awaiting: str | None = None
    refined = refine(version_check, candidates)
    for _attempt in range(MAX_CORE_BUILD_LOOKUPS):
        offered = refined.get("latest_version")
        if refined.get("update_available") is not True or not isinstance(offered, str):
            break
        if is_published(offered) is not False:
            break
        awaiting = awaiting or offered
        candidates = [item for item in candidates if item.strip() != offered]
        refined = refine({**version_check, "latest_version": current_version}, candidates)
    else:
        # Every lookup named a missing build, so nothing below them is known
        # to be installable either.
        refined = refine({**version_check, "latest_version": current_version}, [current_version])
    if awaiting is not None:
        refined["awaiting_core_version"] = awaiting
    return refined


__all__ = [
    "MAX_CORE_BUILD_LOOKUPS",
    "core_build_checker",
    "forget_core_build_answers",
    "lookup_core_build",
    "newest_published_offer",
]
