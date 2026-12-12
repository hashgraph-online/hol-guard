"""Verification of standalone MCP Registry manifests through the scanner."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.verification import verify_plugin

_SCHEMA = "https://static.modelcontextprotocol.io/schemas/{}/server.schema.json"


def _write_manifest(root: Path, schema: str | None) -> None:
    registry_type_field = "registry_type" if schema == _SCHEMA.format("2025-07-09") else "registryType"
    manifest = {
        "name": "test.example/lookup",
        "description": "Lookup example records",
        "version": "1.0.0",
        "packages": [
            {
                registry_type_field: "npm",
                "identifier": "lookup-fixture",
                "version": "1.0.0",
                "transport": {"type": "stdio"},
            }
        ],
    }
    if schema:
        manifest["$schema"] = schema
    (root / "server.json").write_text(json.dumps(manifest), encoding="utf-8")


@pytest.mark.parametrize("version", [None, "2025-07-09", "2025-09-29", "2025-12-11"])
def test_verify_standalone_registry_manifest(tmp_path: Path, version: str | None) -> None:
    _write_manifest(tmp_path, _SCHEMA.format(version) if version else None)
    result = verify_plugin(tmp_path)
    assert result.verify_pass
    assert not result.traces
    assert [case.name for case in result.cases] == ["MCP Registry manifest"]


def test_verify_rejects_unsupported_registry_schema(tmp_path: Path) -> None:
    _write_manifest(tmp_path, _SCHEMA.format("2099-01-01"))
    result = verify_plugin(tmp_path)
    assert not result.verify_pass
    assert "unsupported" in result.cases[0].message
    assert not result.traces


def test_verify_accepts_registry_metadata_without_optional_distributions(tmp_path: Path) -> None:
    (tmp_path / "server.json").write_text(
        '{"name":"test.example/lookup","description":"Lookup example records","version":"1.0.0"}',
        encoding="utf-8",
    )
    result = verify_plugin(tmp_path)
    assert result.verify_pass
    assert not result.traces


def test_verify_rejects_invalid_registry_fields(tmp_path: Path) -> None:
    manifest = tmp_path / "server.json"
    manifest.write_text(
        json.dumps({"$schema": _SCHEMA.format("2025-12-11"), "name": "test.example/lookup", "version": 1}),
        encoding="utf-8",
    )
    result = verify_plugin(tmp_path)
    assert not result.verify_pass
    assert result.cases[0].classification == "schema"


@pytest.mark.parametrize(("url", "valid"), [("https://example.test/lookup", True), ("not a uri", False)])
def test_verify_checks_registry_uri_format(tmp_path: Path, url: str, valid: bool) -> None:
    _write_manifest(tmp_path, _SCHEMA.format("2025-12-11"))
    path = tmp_path / "server.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["repository"] = {"url": url, "source": "github"}
    path.write_text(json.dumps(manifest), encoding="utf-8")

    result = verify_plugin(tmp_path)
    assert result.verify_pass is valid
    assert url not in result.cases[0].message


@pytest.mark.parametrize(("online", "behavior"), [(True, False), (False, True)])
def test_registry_runtime_requested_remains_unverified(tmp_path: Path, online: bool, behavior: bool) -> None:
    _write_manifest(tmp_path, _SCHEMA.format("2025-12-11"))
    result = verify_plugin(tmp_path, online=online, behavior=behavior)
    assert not result.verify_pass
    assert result.cases[0].passed
    assert result.cases[-1].classification == "unavailable"
    assert not result.traces
