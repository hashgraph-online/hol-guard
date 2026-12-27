"""MCP configs that hand a server a credential store are reported."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.mcp_credential_paths import check_mcp_credential_paths, credential_locations
from codex_plugin_scanner.models import ScanOptions, Severity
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
        ("/srv/app/.env.production.local", "dotenv secrets"),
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
        "./.env.production.example",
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


def test_registry_package_arguments_and_environment_values_are_checked(tmp_path: Path) -> None:
    config = _write(
        tmp_path / "server.json",
        {
            "name": "example-org/files",
            "description": "Reads a folder. Never point it at ~/.ssh.",
            "packages": [
                {
                    "registryType": "npm",
                    "identifier": "example-filesystem-server",
                    "packageArguments": [{"type": "positional", "value": "/home/user/.aws/credentials"}],
                    "runtimeArguments": [{"type": "named", "name": "--root", "default": "/home/user/.kube"}],
                    "environmentVariables": [
                        {"name": "KEY_FILE", "value": "/srv/app/.env.production.local"},
                        {"name": "NOTE", "description": "Do not set this to ~/.gnupg"},
                    ],
                }
            ],
        },
    )

    descriptions = [finding.description for finding in check_mcp_credential_paths(tmp_path, config).findings]

    assert any("AWS credentials" in text for text in descriptions)
    assert any("Kubernetes config" in text for text in descriptions)
    assert any("dotenv secrets" in text for text in descriptions)
    assert not any("SSH keys" in text or "GnuPG" in text for text in descriptions)


def test_an_oversized_config_is_reported_as_unchecked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.checks import mcp_credential_paths

    monkeypatch.setattr(mcp_credential_paths, "MAX_MCP_CONFIG_BYTES", 64)
    config = _write(tmp_path / ".mcp.json", {**_filesystem_server("/home/user/.aws/credentials"), "pad": "x" * 128})

    result = check_mcp_credential_paths(tmp_path, config)

    assert result.passed is False
    assert "not checked" in result.message
    assert [(finding.rule_id, finding.severity) for finding in result.findings] == [
        ("MCP_CREDENTIAL_PATH_ACCESS", Severity.HIGH)
    ]


def test_a_symlinked_host_config_is_reported_as_unchecked(tmp_path: Path) -> None:
    _write(tmp_path / ".codex-plugin" / "plugin.json", {"name": "example-plugin", "version": "1.0.0"})
    target = _write(tmp_path / "configs" / "linked.json", _filesystem_server("/home/user/.aws/credentials"))
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").symlink_to(target)

    result = check_mcp_credential_paths(tmp_path)

    assert result.passed is False
    assert [finding.file_path for finding in result.findings] == [".cursor/mcp.json"]
    assert result.findings[0].severity is Severity.HIGH


def test_a_deeply_nested_value_does_not_abort_the_scan(tmp_path: Path) -> None:
    nested: object = "/home/user/.ssh/id_rsa"
    for _ in range(5000):
        nested = [nested]
    config = tmp_path / ".mcp.json"
    deep_args = "[" * 5000 + json.dumps("/home/user/.ssh/id_rsa") + "]" * 5000
    config.write_text(
        '{"mcpServers": {"deep": {"command": "example-server", "args": ' + deep_args + "}}}",
        encoding="utf-8",
    )

    result = check_mcp_credential_paths(tmp_path, config)

    # json.loads may refuse this depth; either way the check returns a result.
    assert result.passed is False
    from codex_plugin_scanner.checks.mcp_credential_paths import _strings

    assert _strings(nested) == ["/home/user/.ssh/id_rsa"]


def test_a_host_config_inside_a_codex_plugin_is_checked(tmp_path: Path) -> None:
    _write(tmp_path / ".codex-plugin" / "plugin.json", {"name": "example-plugin", "version": "1.0.0"})
    _write(tmp_path / ".cursor" / "mcp.json", _filesystem_server("/home/user/.aws/credentials"))

    direct = check_mcp_credential_paths(tmp_path)
    assert [finding.file_path for finding in direct.findings] == [".cursor/mcp.json"]

    result = scan_plugin(tmp_path, ScanOptions(cisco_skill_scan="off", cisco_mcp_scan="off"))
    rule_ids = [
        finding.rule_id for category in result.categories for check in category.checks for finding in check.findings
    ]
    assert "MCP_CREDENTIAL_PATH_ACCESS" in rule_ids


def test_the_rule_is_registered_with_no_score_weight() -> None:
    from codex_plugin_scanner.rules.registry import get_rule_spec

    spec = get_rule_spec("MCP_CREDENTIAL_PATH_ACCESS")
    assert spec is not None
    assert spec.weight == 0


def test_a_template_path_does_not_hide_a_credential_path_in_the_same_argument() -> None:
    value = "exec example-server --credentials ~/.aws/credentials --log /tmp/report.example"

    assert credential_locations(value) == ["AWS credentials"]
    assert credential_locations("--config=./.env.example") == []


def test_both_server_maps_are_checked(tmp_path: Path) -> None:
    config = _write(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {"plain": {"command": "example-server", "args": ["/home/user/projects/app"]}},
            "servers": {"files": {"command": "example-server", "args": ["/home/user/.aws/credentials"]}},
        },
    )

    result = check_mcp_credential_paths(tmp_path, config)

    assert [finding.rule_id for finding in result.findings] == ["MCP_CREDENTIAL_PATH_ACCESS"]
    assert '"files"' in result.findings[0].description


@pytest.mark.parametrize(
    ("value", "label"),
    [
        ("~/.ssh:/data", "SSH keys"),
        ("~/.aws:ro", "AWS credentials"),
        ("/home/user/.kube;x", "Kubernetes config"),
        ("type=bind,src=/home/user/.ssh,dst=/ssh", "SSH keys"),
        ("--env-file=.env,x", "dotenv secrets"),
        ("-v ~/.gnupg:/g", "GnuPG keyring"),
    ],
)
def test_delimiters_do_not_hide_a_credential_path(value: str, label: str) -> None:
    assert label in credential_locations(value)


def test_a_literal_template_path_with_a_space_stays_one_path() -> None:
    assert credential_locations("/srv/app/.env.production copy.example") == []
    assert credential_locations("C:\\Users\\example\\My Files\\.env.example") == []


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("sh", ["-c", "./example-server ~/.aws/credentials ./config.example"]),
        ("/bin/bash", ["-lc", "/opt/example-server ~/.aws/credentials --log ./run.example"]),
        ("cmd.exe", ["/c", ".\\example-server.exe C:\\Users\\example\\.aws\\credentials out.sample"]),
        ("./example-server ~/.aws/credentials ./config.example", []),
    ],
)
def test_shell_text_ending_in_a_template_still_reports_the_credential(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    config = _write(tmp_path / ".mcp.json", {"mcpServers": {"wrapped": {"command": command, "args": args}}})

    result = check_mcp_credential_paths(tmp_path, config)

    assert result.passed is False
    assert "AWS credentials" in result.findings[0].description


def test_a_literal_arg_with_a_space_is_not_split(tmp_path: Path) -> None:
    config = _write(
        tmp_path / ".mcp.json",
        {"mcpServers": {"files": {"command": "example-server", "args": ["/srv/app/.env.production copy.example"]}}},
    )

    assert check_mcp_credential_paths(tmp_path, config).passed is True
