"""Provision the verified release's runtime for opt-in Marketplace CI reporting."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping

from .action_runner import _public_repository_for_publish_hint
from .version import __version__


def install_report_runtime(environ: Mapping[str, str]) -> bool:
    """Install only the same-version native payload pinned by the verified pure wheel."""
    if not (
        environ.get("GITHUB_SHA")
        and environ.get("GITHUB_RUN_ID")
        and environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
        and environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        and _public_repository_for_publish_hint(
            repository=environ.get("GITHUB_REPOSITORY", ""),
            server_url=environ.get("GITHUB_SERVER_URL", "https://github.com"),
            event_path=environ.get("GITHUB_EVENT_PATH", ""),
        )
    ):
        return True

    from .guard.cli.native_wheel_sources import NativeWheelError, installed_native_wheel_manifest, is_alpha_version
    from .guard.cli.update_native_wheel import (
        bundled_native_runtime_missing,
        download_native_wheel,
        install_native_payload,
    )

    if not bundled_native_runtime_missing():
        return True
    # The Marketplace Action has already checked this pure wheel's digest and
    # provenance. Refuse to substitute an alpha or remotely discovered manifest.
    manifest = None if is_alpha_version(__version__) else installed_native_wheel_manifest(__version__)
    if manifest is None:
        return False
    try:
        downloaded = download_native_wheel(__version__)
        try:
            if manifest.get(downloaded.path.name) != downloaded.sha256:
                return False
            install_native_payload(downloaded.path)
        finally:
            downloaded.cleanup()
    except (OSError, NativeWheelError, ValueError):
        return False
    return True


def main() -> int:
    try:
        installed = install_report_runtime(os.environ)
    except (ImportError, OSError, RuntimeError, ValueError):
        installed = False
    if not installed:
        print("HOL CI reporting will be skipped unless the matching native runtime is available.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
