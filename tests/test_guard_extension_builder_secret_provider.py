"""The secret-provider generator creates a safe manifest and uses native conformance."""

from __future__ import annotations

import hashlib
import json
import runpy
from pathlib import Path

import pytest

from codex_plugin_scanner import cli
from codex_plugin_scanner.guard.cli import extension_builder_secret_provider
from codex_plugin_scanner.guard.redaction import redact_local_path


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
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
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
        artifact_dir / "docs" / "guard" / "secret-providers" / "provider.example.md",
        artifact_dir / "tests" / "test_secret_provider_example_conformance.py",
    }
    assert set(result["artifacts"]) == {redact_local_path(str(path)) for path in expected}
    assert expected.issubset({path for path in artifact_dir.rglob("*") if path.is_file()})
    manifest = json.loads((artifact_dir / "contributions/secret-providers/provider.example.json").read_text())
    trust = json.loads((artifact_dir / "contracts/secret-providers/provider.example.trust.v1.json").read_text())
    fixture = json.loads((artifact_dir / "tests/fixtures/secret-providers/provider.example.v1.json").read_text())
    assert manifest["default_enabled"] is False
    assert trust["default_enabled"] is False
    assert trust["local_enablement_required"] is True
    assert fixture["privacy"]["value_in_outward_response"] is False
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    assert trust["manifest_digest"] == hashlib.sha256(canonical).hexdigest()
    generated_test = artifact_dir / "tests/test_secret_provider_example_conformance.py"
    assert str(tmp_path) not in generated_test.read_text()
    monkeypatch.setattr(
        extension_builder_secret_provider,
        "validate_secret_provider_manifest",
        lambda _path: {"passed": True, "problems": []},
    )
    tests = runpy.run_path(str(generated_test))
    tests["test_generated_secret_provider_is_default_off_and_value_free"]()
    tests["test_generated_secret_provider_fixture_matches_manifest"]()
    assert tests["follow_pointer"](["first", "second"], "/0") == "first"
    for invalid_index in ("/-1", "/01"):
        with pytest.raises(AssertionError):
            tests["follow_pointer"](["first", "second"], invalid_index)
    tokens = {"~": "tilde", "slash/path": "slash", "~example": "literal tilde"}
    assert tests["follow_pointer"](tokens, "/~0") == "tilde"
    assert tests["follow_pointer"](tokens, "/slash~1path") == "slash"
    assert tests["follow_pointer"](tokens, "/~0example") == "literal tilde"
    for invalid_escape in ("/~", "/~example"):
        with pytest.raises(AssertionError):
            tests["follow_pointer"](tokens, invalid_escape)


def test_artifact_directory_requires_secret_provider(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    status, result = run(["generate", "--from", "mcp", "--artifact-dir", str(tmp_path)], capsys)
    assert status != 0, result
    assert "--artifact-dir requires --secret-provider" in str(result)


def test_provider_artifacts_require_destinations_within_the_root(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    root.mkdir()
    separate = tmp_path / "separate"
    separate.mkdir()
    linked = root / "docs"
    try:
        linked.symlink_to(separate, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlinks are unavailable.")

    with pytest.raises(extension_builder_secret_provider.BuilderError, match="would leave its artifact directory"):
        extension_builder_secret_provider._write_artifacts(
            root, {root / "manifest.json": "{}", linked / "example.md": "# Example"}
        )

    assert not (root / "manifest.json").exists()
    assert not list(separate.iterdir())


def test_secret_provider_artifact_names_preserve_distinct_slugs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for slug in ("example-one", "example_one", "example.one", "con"):
        status, result = run(
            [
                "generate",
                "--secret-provider",
                "--from",
                "secret-provider",
                "--slug",
                slug,
                "--publisher",
                "example-org",
                "--artifact-dir",
                str(tmp_path),
            ],
            capsys,
        )
        assert status == 0, result
    assert len(list((tmp_path / "tests").glob("test_*_conformance.py"))) == 4
    assert (tmp_path / "docs/guard/secret-providers/provider.con.md").is_file()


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
