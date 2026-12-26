"""Offer a Desktop Core update only once its signed build can be downloaded.

A release's wheel reaches PyPI, and its tag exists, before the separate Core
build that Guard Desktop installs is uploaded: minutes for an alpha, more than
an hour for some stable releases. Until that upload lands, the version is a
real release but not one this app can install, so it is not offered yet.
"""

from __future__ import annotations

import queue
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable

from ..mdm.contracts import ManagedNetworkPolicy
from ..mdm.network import ManagedNetworkError, managed_urlopen
from .update_alpha_tag_lookup import AlphaTagAnswers
from .update_desktop_core import CORE_UPDATER_USER_AGENT, DesktopCoreUpdateError, core_build_url

# A missing build is asked about again soon: its upload normally follows
# within minutes.
MISSING_BUILD_TTL_SECONDS = 60.0
# One status check spends at most this long, and asks about this many builds.
# The dashboard gives up on the whole status reply after ten seconds.
LOOKUP_BUDGET_SECONDS = 3.0
MAX_CORE_BUILD_LOOKUPS = 3
# GitHub answers for an uploaded file by redirecting to its storage, and with
# "not found" otherwise, so the redirect is the answer and is not followed.
_UPLOADED_REDIRECT = 302

VersionCheck = dict[str, object]
CoreBuildLookup = Callable[[str], bool | None]

_ANSWERS = AlphaTagAnswers(missing_ttl=MISSING_BUILD_TTL_SECONDS)


def _ask(url: str, network_policy: ManagedNetworkPolicy | None, deadline: float) -> bool | None:
    for name in (f"{url}.json", url):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        request = urllib.request.Request(name, headers={"User-Agent": CORE_UPDATER_USER_AGENT}, method="HEAD")
        try:
            with managed_urlopen(request, timeout=remaining, policy=network_policy, allow_redirects=False):
                pass
        except urllib.error.HTTPError as error:
            with error:
                if error.code == _UPLOADED_REDIRECT:
                    continue
                return False if error.code == 404 else None
        except (ManagedNetworkError, OSError, TimeoutError, urllib.error.URLError):
            return None
    return True


def lookup_core_build(url: str, network_policy: ManagedNetworkPolicy | None, *, deadline: float) -> bool | None:
    """Ask whether the Core build at ``url`` and its manifest are uploaded.

    The two are separate uploads and an update needs both. True when both are
    there, False when either is not, None when that could not be learned by
    ``deadline``. A network timeout only bounds one step of a request, so the
    requests run on their own thread and the caller stops waiting on time.
    """

    answers: queue.SimpleQueue[bool | None] = queue.SimpleQueue()

    def work() -> None:
        answer: bool | None = None
        try:
            answer = _ask(url, network_policy, deadline)
        finally:
            answers.put(answer)

    threading.Thread(target=work, name="core-build-lookup", daemon=True).start()
    try:
        return answers.get(timeout=max(0.0, deadline - time.monotonic()))
    except queue.Empty:
        return None


def core_build_checker(network_policy: ManagedNetworkPolicy | None) -> CoreBuildLookup:
    """Build the check for one status request.

    Remembered answers are free. New ones share one time budget and one lookup
    limit; past either, a build counts as unverifiable.
    """

    deadline = time.monotonic() + LOOKUP_BUDGET_SECONDS
    lookups = 0

    def fetch(url: str) -> tuple[bool | None, float | None]:
        nonlocal lookups
        if lookups >= MAX_CORE_BUILD_LOOKUPS:
            return None, None
        lookups += 1
        return lookup_core_build(url, network_policy, deadline=deadline), None

    def is_published(version: str) -> bool | None:
        try:
            url = core_build_url(version)
        except DesktopCoreUpdateError:
            return None
        return None if url is None else _ANSWERS.answer(url, fetch, deadline=deadline)

    return is_published


def forget_core_build_answers() -> None:
    """Drop every remembered answer (tests and fresh starts)."""

    _ANSWERS.clear()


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
    while refined.get("update_available") is True:
        offered = refined.get("latest_version")
        if not isinstance(offered, str) or is_published(offered) is not False:
            break
        awaiting = awaiting or offered
        # From here on every offer comes from the candidates, so each pass
        # drops one and the walk ends.
        candidates = [item for item in candidates if item.strip() != offered]
        refined = refine({**version_check, "latest_version": current_version}, candidates)
    if awaiting is not None:
        refined["awaiting_core_version"] = awaiting
    return refined


__all__ = [
    "LOOKUP_BUDGET_SECONDS",
    "MAX_CORE_BUILD_LOOKUPS",
    "MISSING_BUILD_TTL_SECONDS",
    "core_build_checker",
    "forget_core_build_answers",
    "lookup_core_build",
    "newest_published_offer",
]
