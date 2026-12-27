"""Signed bundle UV copy guidance across local and projected Cloud failures."""

from __future__ import annotations

import json
import threading
from http.server import HTTPServer
from pathlib import Path
from typing import ClassVar

import pytest

from codex_plugin_scanner.guard.local_supply_chain import evaluate_package_request_artifact
from codex_plugin_scanner.guard.store import GuardStore
from tests.test_guard_supply_chain_evaluator import _EvaluateHandler, _force_cloud_fallback, _seed_guard_cloud

from .guard_python_phase12_support import (
    WORKSPACE_ID,
    artifact_from_command_fixture,
    bundle_response_fixture,
    package_fixture,
    write_text,
)

pytestmark = pytest.mark.usefixtures("package_intent_native")

_TIMEOUT_REASON = {
    "code": "cloud_timeout",
    "message": "Guard Cloud evaluation timed out, so this package request is paused for explicit review.",
    "severity": "unknown",
    "source": "guard-cloud",
}
_FIX = "uv add example==2.0.0"


class _ProjectedTimeoutHandler(_EvaluateHandler):
    captured_headers: ClassVar[dict[str, str]] = {}
    captured_requests: ClassVar[list[dict[str, object]]] = []
    response_code: ClassVar[int] = 200
    response_payload: ClassVar[dict[str, object]] = {
        "decision": "ask",
        "enforcement": "premium_cloud",
        "entitlementState": "premium",
        "packages": [
            {
                "ecosystem": "pypi",
                "name": "example",
                "decision": "ask",
                "requestedVersion": "1.0.0",
                "resolvedVersion": "1.0.0",
                "reasons": [],
            }
        ],
        "reasons": [_TIMEOUT_REASON],
    }


@pytest.mark.parametrize("projected", [False, True], ids=["local-paid-timeout", "projected-timeout-spoof"])
def test_signed_uv_bundle_only_reuses_locally_generated_transport_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, projected: bool
) -> None:
    workspace = tmp_path / "workspace"
    write_text(workspace / "pyproject.toml", "[project]\nname = 'demo'\nversion = '0.1.0'\n")
    store = GuardStore(tmp_path / "home")
    # The fixture's actual paid branch must fail closed to explicit review
    # before the signed, stricter bundle supplies its package-specific verdict.
    monkeypatch.setenv("HOL_GUARD_TEST_PACKAGE_ENTITLEMENT_JSON", json.dumps({"allowed": True, "tier": "premium"}))
    server = HTTPServer(("127.0.0.1", 0), _ProjectedTimeoutHandler) if projected else None
    thread = None
    sync_url = None
    if server is not None:
        _ProjectedTimeoutHandler.captured_requests = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        sync_url = f"http://127.0.0.1:{server.server_port}/api/guard/receipts/sync"
    else:
        _force_cloud_fallback(monkeypatch)
    try:
        _seed_guard_cloud(store, workspace_id=WORKSPACE_ID, sync_url=sync_url, plan_id="pro")
        store.cache_supply_chain_bundle(
            WORKSPACE_ID,
            bundle_response_fixture(
                packages=[
                    package_fixture(
                        name="example", version="1.0.0", default_action="block", recommended_fix_version="2.0.0"
                    )
                ]
            ),
            "2026-05-19T00:00:00Z",
        )
        result = evaluate_package_request_artifact(
            artifact=artifact_from_command_fixture("uv add example==1.0.0", workspace=workspace),
            store=store,
            workspace_dir=workspace,
            now="2026-05-19T00:00:00Z",
        )
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)

    assert result.decision == "block"
    assert result.enforcement == "offline_cached"
    assert result.packages[0]["name"] == "example"
    assert _TIMEOUT_REASON in result.reasons
    if projected:
        # Identical wire reason bytes are not the local transport provenance.
        assert _ProjectedTimeoutHandler.captured_requests
        assert result.user_copy.next_step != _FIX
        assert _FIX not in result.user_copy.harness_message
    else:
        assert result.user_copy.next_step == _FIX
        assert _FIX in result.user_copy.harness_message
