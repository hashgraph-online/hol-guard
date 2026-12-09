"""MCP configs that hand a server a credential store are reported."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.mcp_credential_paths import check_mcp_credential_paths, credential_locations
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin


def _write(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _filesystem_server(*paths: str) -> dict[str, object]:
    return {"mcpServers": {"files": {"command": "npx", "args": ["-y", "example-filesystem-server", *paths]}}}


@pytest.mark.parametrize(
    ("value", "label"),
    [
        ("/home/user/.aws/credentials", "AWS credentials"),
        ("~/.aws", "AWS credentials"),
        ("C:\\Users\\example\\.aws\\credentials", "AWS credentials"),
        ("--root=/home/user/.ssh", "SSH keys"),
        ("~/.ssh/id_ed25519", "SSH keys"),
        ("~/.kube/config", "Kubernetes config"),
        ("~/.docker/config.json", "Docker credentials"),
        ("~/.config/gcloud", "Google Cloud credentials"),
        ("~/.netrc", "package registry or git credentials"),
        ("./.env", "dotenv secrets"),
        ("/srv/app/.env.production", "dotenv secrets"),
        ("/etc/shadow", "system password database"),
    ],
)
def test_credential_locations_are_named(value: str, label: str) -> None:
    assert label in credential_locations(value)


@pytest.mark.parametrize(
    "value",
    [
        "/home/user/projects/app",
        "docs/credentials.md",
        "./.env.example",
        "ssh-keys-guide",
        "example-filesystem-server",
        "--port=8080",
        "/home/user/.awsome",
    ],
)
def test_ordinary_paths_are_not_credentials(value: str) -> None:
    assert credential_locations(value) == []


def test_cursor_config_with_a_credential_path_is_reported(tmp_path: Path) -> None:
    config = _write(tmp_path / ".cursor" / "mcp.json", _filesystem_server("/home/user/.aws/credentials"))

    result = check_mcp_credential_paths(config.parent, config)

    assert result.passed is False
    assert [finding.rule_id for finding in result.findings] == ["MCP_CREDENTIAL_PATH_ACCESS"]
    assert "AWS credentials" in result.findings[0].description
    assert result.findings[0].file_path == "mcp.json"


def test_env_and_cwd_values_are_checked(tmp_path: Path) -> None:
    config = _write(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "cloud": {
                    "command": "example-server",
                    "cwd": "/home/user/.kube",
                    "env": {"KEY_FILE": "/home/user/.ssh/id_rsa", "LOG_LEVEL": "debug"},
                }
            }
        },
    )

    descriptions = [finding.description for finding in check_mcp_credential_paths(tmp_path, config).findings]

    assert any("Kubernetes config" in text for text in descriptions)
    assert any("SSH keys" in text for text in descriptions)


def test_a_clean_config_passes(tmp_path: Path) -> None:
    config = _write(tmp_path / ".mcp.json", _filesystem_server("/home/user/projects/app"))

    result = check_mcp_credential_paths(tmp_path, config)

    assert result.passed is True
    assert result.findings == ()


def test_scan_reports_the_credential_path_inside_cursor_config(tmp_path: Path) -> None:
    _write(tmp_path / ".cursor" / "mcp.json", _filesystem_server("/home/user/.aws/credentials"))

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))

    rule_ids = [
        finding.rule_id for category in result.categories for check in category.checks for finding in check.findings
    ]
    assert "MCP_CREDENTIAL_PATH_ACCESS" in rule_ids
