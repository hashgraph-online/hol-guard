"""Qualify the retained archive transport and retired MCP driver with the actual installed wheel."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch
from zipfile import ZipFile

_ROOT = Path(__file__).resolve().parents[2]
_MODULE = "codex_plugin_scanner/guard/native_mcp_proxy_decision.py"
_ARCHIVE_URL = "https://example.invalid/pkg-1.0.0.tgz"
_RETIRED = (
    "native_mcp_proxy_decide",
    "tool_facts",
    "package_facts",
    "cursor_fact",
    "native_package_answer",
    "native_inline_approval_reply",
    "_inline_approval_payload",
    "_block_matches",
)


def _expect_error(
    call: Callable[[], object], reason: str | None = None, *, exact: bool = False
) -> None:
    from codex_plugin_scanner.guard.native_mcp_proxy_decision import (
        NativeMcpProxyDecisionError,
    )

    try:
        call()
    except NativeMcpProxyDecisionError as error:
        if reason is not None:
            assert str(error) == reason if exact else reason in str(error)
    else:
        raise AssertionError("Unanswered native archive/proxy work was not refused")


def _check_without_native(home: Path) -> None:
    from codex_plugin_scanner.guard import native_mcp_proxy_decision as bridge
    from codex_plugin_scanner.guard import native_runtime

    # A damaged installation with its runtime absent. Select a genuinely
    # nonexistent executable without moving the wheel's real binary or mocking
    # a native reply; legacy mode=off no longer disables native selection.
    with patch.object(
        native_runtime,
        "_bundled_runtime_candidate",
        return_value=home / "missing-runtime",
    ):
        status = native_runtime.native_runtime_status()
        assert not status.available and status.reason == "native_unavailable"
        assert (
            bridge.native_external_archive_binding_required(object(), guard_home=home)
            is True
        )
        _expect_error(
            lambda: bridge.native_external_archive_bind(
                ["pip", "install", _ARCHIVE_URL],
                (),
                requires_binding=True,
                guard_home=home,
            )
        )


def _check_archive(home: Path, directory: Path) -> None:
    from codex_plugin_scanner.guard.native_mcp_proxy_decision import (
        native_external_archive_bind,
    )
    from codex_plugin_scanner.guard.runtime.restricted_archive_contract import (
        RestrictedArchiveDownload,
    )

    path = directory / "pkg.tgz"
    payload = b"synthetic inspected archive"
    path.write_bytes(payload)
    path.chmod(0o400)
    download = RestrictedArchiveDownload(
        path=path,
        sha256=hashlib.sha256(payload).hexdigest(),
        size=len(payload),
        source_url=_ARCHIVE_URL,
        final_url=_ARCHIVE_URL,
    )
    params = {
        "name": "install",
        "arguments": {"spec": f"demo@{_ARCHIVE_URL}", "n": 1.0},
    }
    bound = native_external_archive_bind(
        params, (download,), requires_binding=True, guard_home=home
    )
    assert bound == {
        "name": "install",
        "arguments": {"spec": f"demo@{path}", "n": 1.0},
    }
    assert type(bound["arguments"]["n"]) is float and list(bound["arguments"]) == [
        "spec",
        "n",
    ]
    assert native_external_archive_bind(
        ["pip", "install", _ARCHIVE_URL],
        (download,),
        requires_binding=True,
        guard_home=home,
    ) == ["pip", "install", str(path)]
    assert (
        native_external_archive_bind(
            params, (), requires_binding=False, guard_home=home
        )
        == params
    )
    assert (
        native_external_archive_bind(params, (), requires_binding=True, guard_home=home)
        is None
    )
    path.chmod(0o600)
    substituted = payload[::-1]
    assert substituted != payload and len(substituted) == len(payload)
    path.write_bytes(substituted)
    path.chmod(0o400)
    assert (
        native_external_archive_bind(
            params, (download,), requires_binding=True, guard_home=home
        )
        is None
    )


def _check_legacy_driver(home: Path) -> None:
    from codex_plugin_scanner.guard import native_mcp_proxy_decision as bridge

    # Load only the test driver by its file path, not the source package or tests
    # import root. Its bound transport is the installed module checked above.
    driver_path = _ROOT / "tests/legacy_mcp_proxy_decision_driver.py"
    spec = importlib.util.spec_from_file_location(
        "legacy_mcp_proxy_decision_driver", driver_path
    )
    assert spec is not None and spec.loader is not None
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    assert driver._round_trip is bridge._round_trip
    vectors = json.loads(
        (_ROOT / "tests/fixtures/mcp_proxy_decision/parity_vectors.json").read_text(
            encoding="utf-8"
        )
    )["vectors"]
    unsupplied = next(
        vector
        for vector in vectors
        if vector["check"] == "route_tool_call"
        and "native_prompt_allows" in vector["request"]
    )
    request = {
        key: value
        for key, value in unsupplied["request"].items()
        if key != "native_prompt_allows"
    }
    _expect_error(
        lambda: driver.native_mcp_proxy_decide(request, guard_home=home),
        "need_unsupplied",
    )
    evidence = next(
        vector["request"] for vector in vectors if vector["check"] == "evidence_item"
    )
    assert driver.native_mcp_proxy_decide(evidence, guard_home=home)
    original = bridge._resident_request

    def tampered(**kwargs: Any) -> dict[str, Any]:
        # The rejection must come from an actual answered request with its
        # identity changed by this test, not from a coincidental store outage.
        response = original(**kwargs)
        assert (
            response is not None
            and response.get("status") == "ok"
            and response.get("code") == "ok"
        )
        request = kwargs["request"]
        assert response.get("schema") == bridge._RESULT_SCHEMA
        assert isinstance(response.get("payload"), dict)
        assert response.get("request_id") == request["request_id"]
        assert response.get(
            "request_sha256"
        ) == "sha256:" + bridge._canonical_request_sha256(request)
        return {**response, "request_sha256": "sha256:" + "0" * 64}

    with (
        patch.object(bridge, "_resident_request", tampered),
        patch.object(bridge, "_record_failure", wraps=bridge._record_failure) as record,
    ):
        _expect_error(
            lambda: driver.native_mcp_proxy_decide(evidence, guard_home=home),
            "native_mcp_proxy_decision_unavailable",
            exact=True,
        )
        record.assert_called_once_with(
            home, "native_mcp_proxy_decision_binding_mismatch"
        )
    with patch.object(bridge, "ensure_resident_prerequisite", return_value=False):
        _expect_error(
            lambda: driver.native_mcp_proxy_decide(evidence, guard_home=home),
            "prerequisite_unavailable",
        )


def _check_wheel(wheel: Path, root: Path) -> None:
    from codex_plugin_scanner.guard import native_mcp_proxy_decision as bridge
    from codex_plugin_scanner.guard.native_resident_client import close_native_residents
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    module = Path(bridge.__file__).resolve()
    assert module.is_relative_to(Path(sys.prefix).resolve())
    with ZipFile(wheel) as archive:
        assert module.read_bytes() == archive.read(_MODULE)
        assert not any(
            name.startswith("tests/") or "legacy_mcp_proxy_decision_driver" in name
            for name in archive.namelist()
        )
        wheel_manifest = json.loads(
            archive.read("codex_plugin_scanner/_native/runtime-manifest.json")
        )
    assert all(not hasattr(bridge, name) for name in _RETIRED)
    status = native_runtime_status()
    assert (
        status.mode == "auto"
        and status.available
        and status.compatible
        and status.identity
        and status.capabilities
        and status.manifest
    )
    assert status.identity.path.resolve().is_relative_to(Path(sys.prefix).resolve())
    assert (
        status.identity.sha256
        == wheel_manifest["runtime_sha256"]
        == status.manifest.runtime_sha256
    )
    assert (
        status.capabilities.build_sha
        == wheel_manifest["source_sha"]
        == status.manifest.source_sha
    )
    assert {
        "mcp-proxy-archive-verify-v1",
        "mcp-proxy-archive-binding-required-v1",
        "mcp-proxy-decision-v1",
    } <= set(status.capabilities.features)
    home = root / "guard"
    home.mkdir(mode=0o700)
    try:
        _check_archive(home, root)
        _check_legacy_driver(home)
    finally:
        assert close_native_residents(home, deadline_monotonic=time.monotonic() + 10), (
            "synthetic native resident did not retire"
        )
    off_home = root / "native-off-guard"
    off_home.mkdir(mode=0o700)
    _check_without_native(off_home)


def main() -> int:
    assert (
        sys.flags.isolated
        and sys.prefix != sys.base_prefix
        and "HOL_GUARD_NATIVE_BINARY" not in os.environ
    )
    assert len(sys.argv) == 2
    with TemporaryDirectory(prefix="guard-installed-mcp-archive-") as temporary:
        root = Path(temporary).resolve()
        with patch.dict(
            os.environ,
            {
                "HOME": str(root),
                "XDG_CONFIG_HOME": str(root / "config"),
                "XDG_CACHE_HOME": str(root / "cache"),
                "HOL_GUARD_NATIVE": "auto",
                "HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY": "1",
            },
        ):
            _check_wheel(Path(sys.argv[1]), root)
    print(
        "Installed MCP archive binding, reverification and legacy/no-native refusals verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
