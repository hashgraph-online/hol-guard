"""Check public update status using the native planner in the installed CI wheel."""

from __future__ import annotations

import io
import json
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from urllib.request import Request


def check(root: Path) -> None:
    from codex_plugin_scanner.guard.cli import update_release_candidates
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    status = native_runtime_status()
    assert status.mode == "auto" and status.available and status.compatible
    assert status.identity and status.manifest and status.capabilities
    assert status.identity.sha256 == status.manifest.runtime_sha256
    assert status.capabilities.build_sha == status.manifest.source_sha
    assert status.capabilities.features.count("native-update-release-candidate-plan-v1") == 1
    assert status.capabilities.features.count("native-update-release-candidate-overview-v1") == 1
    prefix = Path(sys.prefix).resolve()
    assert status.identity.path.resolve().is_relative_to(prefix)
    assert Path(update_release_candidates.__file__).resolve().is_relative_to(prefix)
    check_report(root)


def check_report(root: Path) -> None:
    from codex_plugin_scanner.guard.cli import update_commands, update_release_candidates
    from codex_plugin_scanner.guard.mdm import runtime_request
    from codex_plugin_scanner.guard.routes.update_calls import UPDATE_CALLS
    from codex_plugin_scanner.guard.store import GuardStore

    calls: list[str] = []
    tags: list[str] = []
    plans: list[str] = []
    body = json.dumps(
        {
            "info": {"version": "90.0.3a1"},
            "releases": {
                "90.0.1": [{"requires_python": ">=3.10"}],
                "90.0.2": [{"requires_python": ">=3.10"}],
                "90.0.3a1": [{"requires_python": ">=3.10"}],
                "90.0.4a1": [{"yanked": True}],
            },
        }
    ).encode()
    real = runtime_request.runtime_answer

    def transport(request: Request, **_options: object) -> io.BytesIO:
        assert request.full_url == "https://pypi.org/pypi/hol-guard/json"
        calls.append(request.full_url)
        return io.BytesIO(body)

    def observe(
        feature: str,
        command: str,
        request: (
            Mapping[str, object]
            | str
            | Callable[[], Mapping[str, object] | str | None]
            | runtime_request.RequestWithFeatures
        ),
        **options: Any,
    ) -> dict[str, object] | None:
        reply = real(feature, command, request, **options)
        if command == "update-release-candidate-plan":
            assert reply is not None and reply["result"] == "overview"
            plans.append(feature)
        return reply

    def verify_tag(version: str) -> bool:
        tags.append(version)
        return False

    with (
        patch.object(update_commands, "load_guard_config", return_value=SimpleNamespace(update_channel="alpha")),
        patch.object(
            update_commands, "load_managed_policy", return_value=SimpleNamespace(status="absent", policy=None)
        ),
        patch.object(update_commands, "build_guard_install_surface_payload", return_value={"installer": "pip"}),
        patch.object(
            update_commands,
            "_status_installed_distribution",
            return_value=SimpleNamespace(version="90.0.0", direct_url=None),
        ),
        patch.object(update_commands, "managed_urlopen", transport),
        patch.object(update_commands, "_alpha_liveness_checker", return_value=verify_tag),
        patch.object(update_commands, "_newest_reserved_alpha_version", return_value=None),
        patch.object(runtime_request, "runtime_answer", observe),
        patch.object(update_release_candidates, "_pypi_candidates", side_effect=AssertionError("legacy ranking used")),
    ):
        report = UPDATE_CALLS["update.status"](GuardStore(root / "guard"), {"progress": True})
    assert report["current_version"] == "90.0.0"
    assert report["latest_version"] == "90.0.2" and report["update_available"] is True
    assert len(calls) == 1
    assert tags == ["90.0.3a1"]
    assert plans == ["native-update-release-candidate-overview-v1"]


def main() -> int:
    if not sys.flags.isolated or sys.prefix == sys.base_prefix or "HOL_GUARD_NATIVE_BINARY" in os.environ:
        raise RuntimeError("use the isolated installed environment and its bundled runtime")
    with TemporaryDirectory(prefix="guard-installed-update-plan-") as temporary:
        root = Path(temporary)
        with patch.dict(os.environ, {"HOME": str(root), "XDG_CACHE_HOME": str(root / "cache")}):
            check(root)
    print("Installed update status selected the stable candidate with a single scoped alpha check.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
