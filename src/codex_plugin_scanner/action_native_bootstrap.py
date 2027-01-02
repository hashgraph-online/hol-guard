"""Install and verify the Marketplace Action's exact native runtime."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request

from .guard.cli.native_wheel_sources import (
    RELEASE_DOWNLOAD_PREFIX,
    NativeWheelError,
    is_alpha_version,
    native_wheel_archive_manifest,
)
from .guard.cli.update_native_wheel import bundled_native_runtime_missing, download_native_wheel, install_native_payload
from .guard.mdm.network import managed_urlopen
from .guard.mdm.network_urlopen import ManagedResponse
from .guard.mdm.runtime_request import runtime_offers
from .version import __version__

_RELEASE_ASSET_HOSTS = frozenset({"release-assets.githubusercontent.com", "objects.githubusercontent.com"})
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_OFFLINE_FLAGS = frozenset({"1", "true", "yes", "on", "y", "t"})


def _open_release_asset(request: Request) -> ManagedResponse:
    """Permit one HTTPS handoff from the fixed release repository to its asset CDN."""
    if not request.full_url.startswith(RELEASE_DOWNLOAD_PREFIX):
        raise NativeWheelError("native_wheel_download_failed")
    try:
        return managed_urlopen(request, timeout=30, allow_redirects=False)
    except HTTPError as error:
        if error.code not in _REDIRECT_CODES:
            raise
        with error:
            location = error.headers.get("Location", "")
        parsed = urlsplit(location)
        if (
            parsed.scheme != "https"
            or parsed.netloc not in _RELEASE_ASSET_HOSTS
            or not parsed.path.startswith("/")
            or parsed.fragment
        ):
            raise NativeWheelError("native_wheel_download_failed") from None
        # Build a new request: do not forward headers or credentials from the first hop.
        return managed_urlopen(Request(location), timeout=30, allow_redirects=False)


def install_action_runtime(pure_wheel: Path, version: str, environ: Mapping[str, str]) -> bool:
    """Reuse the verified pure wheel's manifest without discovering other releases."""
    if version != __version__ or is_alpha_version(version):
        return False
    if runtime_offers("native-scanner-category-page-v2", allow_bundled_helper=True):
        return True
    if any(environ.get(flag, "").strip().lower() in _OFFLINE_FLAGS for flag in ("PIP_NO_INDEX", "UV_OFFLINE")):
        return False
    if not bundled_native_runtime_missing():
        return False
    try:
        manifest = native_wheel_archive_manifest(pure_wheel, version)
        downloaded = download_native_wheel(version, opener=_open_release_asset, verified_manifest=manifest)
        try:
            install_native_payload(downloaded.path)
        finally:
            downloaded.cleanup()
    except (OSError, NativeWheelError, ValueError):
        return False
    return runtime_offers("native-scanner-category-page-v2", allow_bundled_helper=True)


def main() -> int:
    try:
        installed = len(sys.argv) == 3 and install_action_runtime(Path(sys.argv[1]), sys.argv[2], os.environ)
    except (ImportError, OSError, RuntimeError, ValueError):
        installed = False
    if not installed:
        print("Required native scanner runtime unavailable.", file=sys.stderr)
    return 0 if installed else 1


if __name__ == "__main__":
    raise SystemExit(main())
