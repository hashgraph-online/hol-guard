"""Prove the installed current and prior runtime construct identical inventory MCP claims."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from codex_plugin_scanner.guard import aibom_mcp_surface_runtime as selection
from codex_plugin_scanner.guard import aibom_trust_metadata as trust
from codex_plugin_scanner.guard import native_runner_authority as authority_module
from codex_plugin_scanner.guard.native_context import bound_context_digest_home
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from codex_plugin_scanner.trust_mcp_scoring import build_mcp_manifest_domain_from_facts, mcp_manifest_facts
from tests.test_installed_surface_read_retirement import _selected_identity

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
]
_STAMP = "2026-01-01T00:00:00Z"


def test_installed_aibom_manifest_current_or_prior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kind = os.environ["HOL_GUARD_SURFACE_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    with ZipFile(Path(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"])) as archive:
        assert Path(trust.__file__).read_bytes() == archive.read("codex_plugin_scanner/guard/aibom_trust_metadata.py")
    status = native_runtime_status()
    assert status.capabilities is not None
    assert ("aibom-mcp-manifest-trust-claims-v1" in status.capabilities.features) == (kind == "current")
    home = (tmp_path / "guard-home").resolve()
    home.mkdir(mode=0o700)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    manifest = workspace / ".mcp.json"
    manifest.write_text(
        '{"mcpServers":{"synthetic-a":{"command":"synthetic-private-command"},'
        '"synthetic-b":{"command":"synthetic-private-command"}}}',
        encoding="utf-8",
    )
    facts = mcp_manifest_facts(workspace)
    assert facts is not None
    prior_domain = build_mcp_manifest_domain_from_facts(facts)
    original = authority_module.native_runner_authority
    calls = []

    def observe(operation, args, **kwargs):
        if kwargs.get("guard_home") is not None:
            assert Path(kwargs["guard_home"]).resolve() == home
        if operation == "aibom_mcp_manifest_trust_claims":
            assert args["manifest"] == facts.to_wire()
            assert set(args) == {"captured_at", "manifest", "cisco_layers", "security"}
        calls.append((operation, args))
        return original(operation, args, **kwargs)

    monkeypatch.setattr(trust, "native_runner_authority", observe)
    monkeypatch.setattr(authority_module, "native_runner_authority", observe)
    try:
        with bound_context_digest_home(home), selection.mcp_surface_claims_scope(home):
            actual = []
            for name in ("synthetic-a", "synthetic-b"):
                artifact = SimpleNamespace(
                    artifact_type="mcp_server",
                    name=name,
                    config_path=str(manifest),
                    command="synthetic-private-command",
                    url=None,
                    transport="stdio",
                )
                actual.append(
                    trust.apply_local_trust_metadata(
                        artifact,
                        captured_at=_STAMP,
                        item_kind="mcp_server",
                        metadata={},
                        workspace_dir=workspace,
                    )
                )
            expected = original(
                "aibom_trust_claims",
                {
                    "captured_at": _STAMP,
                    "domain": trust._domain_request(prior_domain),
                    "cisco_layers": [],
                    "security": None,
                },
                guard_home=home,
            )
        for report in actual:
            assert report["trustResolution"] == expected["resolution"]
            assert report["trustLayers"] == expected["layers"]
            assert "localSecurity" not in report
        projected = [args for operation, args in calls if operation == "aibom_mcp_manifest_trust_claims"]
        baseline = [
            args for operation, args in calls if operation == "aibom_trust_claims" and args["domain"] is not None
        ]
        if kind == "current":
            assert len(projected) == 2 and not baseline
        else:
            assert not projected and len(baseline) == 2
        assert _selected_identity(kind) == selected
    finally:
        assert close_native_residents(home)
