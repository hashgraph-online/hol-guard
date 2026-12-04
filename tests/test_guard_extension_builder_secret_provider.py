"""The secret-provider generator creates a safe manifest and uses native conformance."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.guard.cli import extension_builder_secret_provider


def run(arguments: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, object]]:
    status = cli.main(["guard", "extensions", *arguments, "--json"])
    return status, json.loads(capsys.readouterr().out)


def run_human(arguments: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    status = cli.main(["guard", "extensions", *arguments])
    captured = capsys.readouterr()
    return status, captured.out + captured.err


def test_secret_provider_generate_is_default_off_and_value_free(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "provider.example.json"
    status, result = run(
        [
            "generate",
            "--secret-provider",
            "--from",
            "secret-provider",
            "--slug",
            "example",
            "--publisher",
            "example-org",
            "--publisher-name",
            "Example Org",
            "--name",
            "Example Secrets",
            "--output",
            str(output),
        ],
        capsys,
    )
    assert status == 0, result
    manifest = json.loads(output.read_text(encoding="utf-8"))
    assert manifest["id"] == "provider.example"
    assert manifest["default_enabled"] is False
    assert manifest["privacy"]["shares_secret_values"] is False
    assert manifest["privacy"]["shares_connection_credentials"] is False
    assert manifest["endpoints"][0]["paths"] == ["/v1/example/record"]
    assert "fixture-value" not in output.read_text(encoding="utf-8")


def test_secret_provider_generate_writes_a_complete_contribution_root(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    artifact_dir = tmp_path / "contribution"
    status, result = run(
        [
            "generate",
            "--secret-provider",
            "--from",
            "secret-provider",
            "--slug",
            "example",
            "--publisher",
            "example-org",
            "--publisher-name",
            "Example Org",
            "--name",
            "Example Secrets",
            "--output",
            str(tmp_path / "manifest.json"),
            "--artifact-dir",
            str(artifact_dir),
        ],
        capsys,
    )
    assert status == 0, result
    expected = {
        artifact_dir / "contributions" / "secret-providers" / "provider.example.json",
        artifact_dir / "contracts" / "secret-providers" / "provider.example.trust.v1.json",
        artifact_dir / "tests" / "fixtures" / "secret-providers" / "provider.example.v1.json",
        artifact_dir / "docs" / "guard" / "secret-providers" / "example.md",
        artifact_dir / "tests" / "test_secret_provider_example_conformance.py",
    }
    assert set(Path(path) for path in result["artifacts"]) == expected
    assert expected.issubset({path for path in artifact_dir.rglob("*") if path.is_file()})
    manifest = json.loads((artifact_dir / "contributions/secret-providers/provider.example.json").read_text())
    trust = json.loads((artifact_dir / "contracts/secret-providers/provider.example.trust.v1.json").read_text())
    fixture = json.loads((artifact_dir / "tests/fixtures/secret-providers/provider.example.v1.json").read_text())
    assert manifest["default_enabled"] is False
    assert trust["default_enabled"] is False
    assert trust["local_enablement_required"] is True
    assert fixture["privacy"]["value_in_outward_response"] is False
    generated_test = (artifact_dir / "tests/test_secret_provider_example_conformance.py").read_text()
    assert str(tmp_path) not in generated_test


def test_secret_provider_validate_uses_native_conformance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = tmp_path / "provider.json"
    manifest.write_text("{}\n", encoding="utf-8")
    calls: list[tuple[str, dict[str, object]]] = []

    def fake(command: str, request: dict[str, object], *, code: str) -> dict[str, object]:
        calls.append((command, request))
        return {"ok": True, "passed": True, "provider_id": "provider.example", "problems": []}

    monkeypatch.setattr(extension_builder_secret_provider, "_native", fake)
    status, result = run(["validate", "--secret-provider", str(manifest)], capsys)
    assert status == 0, result
    assert result["passed"] is True
    assert calls == [("secret-provider-conformance", {"manifest": str(manifest)})]


def test_secret_provider_validate_fails_when_native_conformance_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = tmp_path / "provider.json"
    manifest.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(
        extension_builder_secret_provider,
        "_native",
        lambda command, request, code: {
            "ok": True,
            "passed": False,
            "provider_id": "provider.example",
            "problems": ["schema_invalid"],
        },
    )
    status, result = run(["validate", "--secret-provider", str(manifest)], capsys)
    assert status == 1
    assert result["passed"] is False


def test_secret_provider_human_output_does_not_render_native_problem_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = tmp_path / "provider.json"
    manifest.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(
        extension_builder_secret_provider,
        "_native",
        lambda command, request, code: {
            "ok": True,
            "passed": False,
            "provider_id": "provider.example",
            "problems": ["synthetic-secret-like-value"],
        },
    )
    status, output = run_human(["validate", "--secret-provider", str(manifest)], capsys)
    assert status == 1
    assert "synthetic-secret-like-value" not in output
    assert "--json" in output


def test_secret_provider_generation_rejects_metadata_that_would_break_schema(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    status, result = run(
        [
            "generate",
            "--secret-provider",
            "--from",
            "secret-provider",
            "--slug",
            "a" * 44,
            "--publisher",
            "example-org",
            "--output",
            str(tmp_path / "provider.json"),
        ],
        capsys,
    )
    assert status != 0
    assert result["error"]["code"] == "secret_provider_metadata"
