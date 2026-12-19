"""Exercise registry artifacts and issue text without network access."""

import json
from pathlib import Path

import pytest

from codex_plugin_scanner import action_runner
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.scanner import scan_plugin
from codex_plugin_scanner.submission import (
    SubmissionMetadata,
    build_submission_issue_body,
    build_submission_issue_title,
    build_submission_payload,
    resolve_submission_metadata,
)
from codex_plugin_scanner.submission_privacy import public_label, public_link


def _sample(root: Path) -> None:
    manifest = root / ".codex-plugin/plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        json.dumps(
            {
                "name": "sample-tools",
                "version": "1.0.0",
                "description": "Read project files",
                "repository": "https://marker.internal/private",
                "interface": {
                    "displayName": "Authorization: Bearer marker",
                    "shortDescription": {"prompt": "marker"},
                    "developerName": "/home/marker/private",
                },
            }
        )
    )


def test_action_registry_payload_keeps_scores_without_private_values(tmp_path, monkeypatch, capsys):
    root = tmp_path / "plugin"
    _sample(root)
    registry = tmp_path / "registry.json"
    for key, value in {
        "MODE": "scan",
        "PLUGIN_DIR": str(root),
        "FORMAT": "json",
        "OUTPUT": str(tmp_path / "report.json"),
        "MIN_SCORE": "0",
        "FAIL_ON": "none",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "PR_COMMENT": "off",
        "SUBMISSION_ENABLED": "false",
        "GITHUB_REPOSITORY": "example/source",
        "GITHUB_SHA": "a" * 40,
        "GITHUB_RUN_ID": "73",
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
        "GITHUB_OUTPUT": str(tmp_path / "outputs"),
        "REGISTRY_PAYLOAD_OUTPUT": str(registry),
    }.items():
        monkeypatch.setenv(key, value)
    assert action_runner.main() == 0
    captured = capsys.readouterr()
    for path in (registry, tmp_path / "report.json", tmp_path / "summary.md"):
        assert "marker" not in path.read_text()
    assert "marker" not in captured.out + captured.err
    payload = json.loads(registry.read_text())
    assert payload["pluginName"] == "sample-tools"
    assert payload["description"] == "Read project files"
    assert payload["author"] == "example"
    assert payload["pluginUrl"] == ""
    assert payload["sourceSha"] == "a" * 40
    assert payload["workflowUrl"] == "https://github.com/example/source/actions/runs/73"
    assert payload["score"] == json.loads((tmp_path / "report.json").read_text())["score"]


@pytest.mark.parametrize(
    "url",
    [
        "https://marker.local/repo",
        "https://127.0.0.1/marker",
        "https://marker:password@example.org/repo",
        "https://example.org/repo?token=marker",
        "https://example.org/repo#marker",
        "file:///home/marker",
        "https://example.org/%6darker",
        "https://example.org/../marker",
        "https://example.org/repo\nmarker",
    ],
)
def test_private_destination_never_changes_to_another_repository(tmp_path, url):
    _sample(tmp_path)
    scan = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    metadata = resolve_submission_metadata(tmp_path, scan, plugin_url=url, github_repository="example/source")
    assert metadata.plugin_url == ""


@pytest.mark.parametrize("field", ["repository", "homepage"])
def test_manifest_destination_accepts_surrounding_spaces(tmp_path, field):
    _sample(tmp_path)
    path = tmp_path / ".codex-plugin/plugin.json"
    manifest = json.loads(path.read_text())
    manifest["repository"] = "  "
    manifest[field] = " https://github.com/example/plugin "
    path.write_text(json.dumps(manifest))
    scan = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    metadata = resolve_submission_metadata(tmp_path, scan, github_repository="example/other")
    assert metadata.plugin_url == "https://github.com/example/plugin"


def test_direct_issue_and_registry_rebuild_public_fields(tmp_path):
    _sample(tmp_path)
    scan = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    metadata = SubmissionMetadata(
        plugin_name="tools\nmarker",
        plugin_url="https://github.com/example/source/tree/main/tools",
        description="Bearer marker",
        author=r"C:\Users\marker",
        category="marker.internal",
    )
    workflow = "https://marker.internal/example/source/actions/runs/1"
    payload = build_submission_payload(
        metadata,
        scan,
        source_repository="/home/marker",
        source_sha="marker",
        workflow_url=workflow,
        scanner_version="ghp_marker",
    )
    assert "marker" not in json.dumps(payload)
    payload.update({"prompt": "marker", "score": -1, "description": "marker"})
    body = build_submission_issue_body(metadata, scan, payload=payload, workflow_url=workflow)
    assert "marker" not in body + build_submission_issue_title(metadata)
    assert metadata.plugin_url in body
    assert f'"score": {scan.score}' in body
    assert "- [x]" not in body


@pytest.mark.parametrize(
    "value",
    [
        "Authorization: Basic Zml4dHVyZTphYmNk",
        "Basic Zml4dHVyZTphYmNk",
        "Basic: Zml4dHVyZTphYmNk followed by other text",
        "Basic:dTpw",
        "Basic: -zpw",
        "Basic: +zpw",
        "Basic _zpw",
        "Basic : Zml4dHVyZTphYmNk",
        "prompt: private input",
        "Request payload: private data",
        "token: private value",
        "tool\u202ename",
        "plug\n## More",
        "127.0.0.1:8123",
        "server.internal",
        "/Users/example/project",
        "ghp_synthetic",
        "https://localhost",
        {"payload": "private"},
    ],
)
def test_skip_private_metadata_without_stringifying(value):
    assert public_label(value, "Other choice") == "Other choice"


def test_public_project_details_survive_projection():
    assert public_label("Outils de sécurité") == "Outils de sécurité"
    url = "https://github.com/example/password-manager/tree/main/skills"
    assert public_link(url) == url
    assert public_link("https://docs.example.org/plugin") == "https://docs.example.org/plugin"
    pinned = url + "/" + "0123456789abcdef" * 4
    assert public_link(pinned) == pinned


@pytest.mark.parametrize(
    "suffix", ["svc", "svc.cluster", "intranet", "test", "invalid", "example", "localdomain", "private"]
)
def test_internal_destinations_are_not_display_text_or_links(suffix):
    host = f"marker.{suffix}"
    assert not public_label(f"See {host} for more")
    assert not public_link(f"https://{host}./repo")
    assert not public_link(f"https://{host}:443/repo")


@pytest.mark.parametrize("name", ["sk-learn", "npm_tools", "sk-tools", "sk_helper", "AkiaTools"])
def test_repository_prefixes_preserve_submission_links(tmp_path, name):
    _sample(tmp_path)
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    repo = f"example/{name}"
    url = f"https://github.com/{repo}"
    workflow = f"{url}/actions/runs/123"
    metadata = SubmissionMetadata(name, url, "Example", "Example", "Tools")
    payload = build_submission_payload(metadata, result, source_repository=repo, workflow_url=workflow)
    assert payload["sourceRepository"] == repo
    assert payload["pluginUrl"] == url
    assert payload["workflowUrl"] == workflow


@pytest.mark.parametrize(
    "credential",
    [
        *(prefix + "s" * 20 for prefix in ("glpat-", "xapp-", "xoxe-", "xoxr-", "xoxb-", "Bearer: ", "bEaReR:")),
        "Basic : Zml4dHVyZTphYmNk",
        "Basic: -zpw",
        "Basic: _zpw",
        "glpat-ab_" + "s" * 17,
        "hf_" + "s" * 34,
        "glsa_" + "s" * 26,
        "SG." + "s" * 16,
        "dop_v1_" + "s" * 6,
        "pypi-" + "AgEIcHlwaS5vcmc",
        "AIza" + "s" * 35,
        "ya29." + "s" * 48,
        "CI_" + "ghp_" + "s" * 36,
        "release-" + "glpat-ab_" + "s" * 17,
        "glpat-" + "s" * 9 + "_" + "s" * 10,
        "sk-" + "s" * 24,
        "sk_live_" + "s" * 24,
        "npm_" + "s" * 36,
        "AKIA" + "A" * 16,
        "ASIA" + "A" * 16,
        *(
            prefix + "s" * 24
            for prefix in ("gldt-", "glrt-", "GR1348941", "shpat_", "rk_live_", "dckr_pat_", "AIza", "xox-")
        ),
        "unknown_" + "ABCDEF1234567890ghijklmn" * 2,
    ],
)
def test_credentials_do_not_reach_public_exports(tmp_path, credential):
    _sample(tmp_path)
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    metadata = SubmissionMetadata(
        plugin_name=credential,
        plugin_url=f"https://github.com/example/{credential}",
        description=f"New {credential}",
        author=credential,
        category=credential,
    )
    payload = build_submission_payload(metadata, result, source_repository=f"example/{credential}")
    body = build_submission_issue_body(metadata, result, payload=payload)
    assert credential not in json.dumps(payload) + body + build_submission_issue_title(metadata)


@pytest.mark.parametrize(
    "text",
    [
        "Prompt Engineering Toolkit",
        "Password manager for teams",
        "A basic configuration helper",
        "Basic: A configuration helper",
        "Basic: Setup",
        "Basic: pre-Open",
        "Basic Open source",
        "Basic: DocumentationHelper",
        "Basic : " + "s" * 20,
        "pypi-package-manager",
        "hf_model_browser",
        "SG.Tools",
    ],
)
def test_ordinary_labels_are_preserved(text):
    assert public_label(text) == text
