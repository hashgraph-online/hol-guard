"""AIBOM exports redact local paths and keep untrusted fields inside table cells."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import aibom_cli
from codex_plugin_scanner.guard.aibom_models import AibomExportFormat
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_aibom_summaries import project_report


@pytest.mark.security_critical
@pytest.mark.parametrize("export_format", ["json", "markdown"])
@pytest.mark.parametrize("outside_home", [False, True])
@pytest.mark.parametrize("present", [False, True])
def test_export_redacts_paths_without_changing_skill_presence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    export_format: AibomExportFormat,
    outside_home: bool,
    present: bool,
) -> None:
    """Both export formats use real paths for presence, but never include their absolute forms."""
    home = tmp_path / "private-home"
    home.mkdir()
    skill_root = tmp_path / "private-workspace" if outside_home else home / ".pi/skills/example"
    skill_root.mkdir(parents=True)
    skill_file = skill_root / "SKILL.md"
    if present:
        skill_file.write_text("---\nname: example\n---\n# Example\n", encoding="utf-8")
    original = {
        "artifact_id": "example-skill",
        "artifact_name": "Example",
        "artifact_type": "skill_file",
        "harness": "pi",
        "source_scope": "global",
        "config_path": str(skill_file),
        "last_policy_action": "allow",
        "present": True,
        "custom_field": "preserve-me",
        "launch_command": f"python {home}/server.py --token fake-secret",
    }
    store = SimpleNamespace(list_inventory=lambda: [original], aibom_sync_summary=lambda: None)
    context = HarnessContext(home, skill_root, tmp_path / "guard")
    monkeypatch.setattr(aibom_cli, "collect_aibom_snapshots", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(aibom_cli, "_resolve_trust_attestation_context", lambda *_args, **_kwargs: {})

    payload = aibom_cli.build_aibom_export_payload(
        store, context, generated_at="2026-09-11T00:00:00Z", export_format=export_format
    )

    artifacts = payload["artifacts"]
    assert isinstance(artifacts, list)
    row = artifacts[0]
    expected = "SKILL.md" if outside_home else "{home}/.pi/skills/example/SKILL.md"
    assert row["config_path"] == expected
    assert row["present"] is present
    assert row["trust_verdict"] == "allow"
    assert row["custom_field"] == "preserve-me"
    assert row["launch_command"] == "python {home}/server.py --token redacted"
    assert "fake-secret" not in json.dumps(payload)
    original_command = original["launch_command"]
    assert isinstance(original_command, str) and original_command.endswith("--token fake-secret")
    assert str(skill_file) not in json.dumps(payload)
    assert str(home) not in json.dumps(payload)
    assert original["config_path"] == str(skill_file)
    assert original["present"] is True


@pytest.mark.parametrize("present", [False, True])
def test_markdown_export_escapes_every_artifact_cell(present: bool, tmp_path: Path) -> None:
    """Pipes, multiline text, HTML and formatting cannot create extra table cells or rows."""
    untrusted = "first\\|second\r\nthird\nfourth <img> `code` [link](url) *bold* _italic_"
    row: dict[str, object] = {
        name: untrusted for name in ("artifact_name", "harness", "artifact_type", "source_scope", "trust_verdict")
    }
    row["present"] = present
    markdown = project_report(
        (),
        generated_at="2026-09-11T00:00:00Z",
        guard_home=tmp_path / "guard",
        markdown_rows=[row, {"artifact_name": "Plain", "present": True}],
    ).markdown
    assert markdown is not None

    table_rows = [line for line in markdown.splitlines() if line.startswith("| ")]
    assert len(table_rows) == 4  # Heading, separator, and exactly two artifact rows.
    cells = table_rows[2].removeprefix("| ").removesuffix(" |").split(" | ")
    assert len(cells) == 6
    assert cells[-1] == ("yes" if present else "no")
    assert all(cell == cells[0] for cell in cells[:5])
    assert "\\|" in cells[0]
    assert "first\\\\" in cells[0]
    assert "second third fourth" in cells[0]
    assert "&lt;img&gt;" in cells[0]
    assert "\\`code\\`" in cells[0]
    assert "\\[link\\]\\(url\\)" in cells[0]
    assert "\\*bold\\*" in cells[0]
    assert "\\_italic\\_" in cells[0]
    assert row["artifact_name"] == untrusted


def test_existing_store_can_export_a_cell_larger_than_one_native_response(
    native_hook_force: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codex_plugin_scanner.cli import main
    from codex_plugin_scanner.guard import aibom_report_compat, native_aibom_summaries
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.store import GuardStore

    # Store a synthetic display name that fits an inventory response, but
    # expands beyond the report's native response cap during HTML escaping.
    # CRLF straddles a transport cut; other splitlines separators and blank
    # cells must exactly match the old rendering.
    name = " " * (native_aibom_summaries._MARKDOWN_CELL_CHARS - 1) + "\r\n" + "&" * (512 * 1024) + "\x85end\u2029"
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home)
    store.record_inventory_artifact(
        artifact=GuardArtifact(
            artifact_id="example-report-item",
            harness="codex",
            name=name,
            artifact_type="skill_file",
            source_scope="global",
            config_path="",
        ),
        artifact_hash="example",
        policy_action="allow",
        changed=False,
        now="2026-10-22T00:00:00Z",
        approved=True,
    )
    [stored] = store.list_inventory()
    assert stored["artifact_name"] == name
    monkeypatch.setattr(aibom_cli, "collect_aibom_snapshots", lambda *_args, **_kwargs: ())
    standalone = project_report((), generated_at="2026-10-22T00:00:00Z", guard_home=guard_home)
    cells: dict[str, object] = {**stored, "trust_verdict": "allow"}
    oracle = aibom_report_compat.render_markdown(
        {"layer_summary": standalone.layer, "trust_summary": standalone.trust, "artifacts": [cells]}
    )
    assert len(oracle.encode()) > 2 * 1024 * 1024
    capabilities = native_aibom_summaries.native_runtime_status().capabilities
    assert capabilities is not None
    if "aibom-report-presentation-v1" in capabilities.features:

        def unexpected_legacy(*_args: object, **_kwargs: object) -> None:
            pytest.fail("new native feature unexpectedly used the compatibility renderer")

        monkeypatch.setattr(aibom_report_compat, "render_markdown", unexpected_legacy)

    assert (
        main(
            [
                "guard",
                "aibom",
                "export",
                "--format",
                "markdown",
                "--home",
                str(tmp_path / "home"),
                "--workspace",
                str(tmp_path),
                "--guard-home",
                str(guard_home),
            ]
        )
        == 0
    )
    got = capsys.readouterr().out
    # Asset content is intentionally large. Avoid dumping it on CI if parity breaks.
    assert len(got) == len(oracle) + 1
    import hashlib

    assert hashlib.sha256(got.encode()).digest() == hashlib.sha256((oracle + "\n").encode()).digest()


@pytest.mark.parametrize("page_fault", ["unavailable", "header", "footer"])
def test_later_page_error_does_not_emit_any_report(
    native_hook_force: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    page_fault: str,
) -> None:
    from dataclasses import replace

    from codex_plugin_scanner.cli import main
    from codex_plugin_scanner.guard import aibom_commands, native_aibom_summaries, native_execution
    from codex_plugin_scanner.guard.native_context import _canonical_request_sha256

    original = native_execution._resident_request
    runtime_status = native_aibom_summaries.native_runtime_status

    def reporting_runtime():
        status = runtime_status()
        assert status.capabilities is not None
        features = (*status.capabilities.features, "aibom-report-presentation-v1")
        return replace(status, capabilities=replace(status.capabilities, features=features))

    def respond(**kwargs):
        if kwargs["operation"] != "aibom_report_summaries":
            return original(**kwargs)
        wire = kwargs["request"]
        calls.append(wire)
        if len(calls) == 3 and page_fault == "unavailable":
            return None
        if len(calls) == 1:
            frame = {"header": "synthetic-heading", "body": "", "footer": "synthetic-footer"}
        else:
            frame = {"header": "", "body": "synthetic-page", "footer": ""}
            if len(calls) == 3:
                frame[page_fault] = "unexpected-page-frame"
        return {
            "schema": kwargs["response_schema"],
            "request_id": wire["request_id"],
            "request_sha256": "sha256:" + _canonical_request_sha256(wire),
            "status": "ok",
            "code": "ok",
            "payload": {
                "layer_summary": {},
                "trust": {},
                "drift": {},
                "presentation": {
                    "redaction_report": {
                        "rawValuesIncluded": False,
                        "redactedFields": [],
                        "symlinkItems": 0,
                        "snapshots": 0,
                    },
                    "markdown": frame,
                },
            },
        }

    calls: list[dict[str, object]] = []
    health: list[tuple[str, str]] = []
    monkeypatch.setattr(
        native_aibom_summaries, "native_record_resident_success", lambda *_args: health.append(("ok", ""))
    )
    monkeypatch.setattr(
        native_aibom_summaries,
        "native_record_resident_failure",
        lambda *_args, reason: health.append(("failure", reason)),
    )
    monkeypatch.setattr(native_aibom_summaries, "_MARKDOWN_PAGE_BYTES", 80)
    monkeypatch.setattr(native_aibom_summaries, "native_runtime_status", reporting_runtime)
    monkeypatch.setattr(native_execution, "_resident_request", respond)
    monkeypatch.setattr(aibom_cli, "collect_aibom_snapshots", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(
        aibom_commands,
        "project_stored_export",
        lambda *_args, **_kwargs: [{"artifact_name": "A"}, {"artifact_name": "B"}],
    )
    assert (
        main(
            [
                "guard",
                "aibom",
                "export",
                "--format",
                "markdown",
                "--home",
                str(tmp_path / "home"),
                "--workspace",
                str(tmp_path),
                "--guard-home",
                str(tmp_path / "guard"),
            ]
        )
        == 1
    )
    assert len(calls) == 3
    modes = [call["presentation"] for call in calls]
    assert all(isinstance(mode, dict) for mode in modes)
    assert [mode.get("rows_only") for mode in modes if isinstance(mode, dict)] == [False, True, True]
    detail = "unavailable" if page_fault == "unavailable" else "invalid_result"
    assert json.loads(capsys.readouterr().out) == {"error": f"native_aibom_report_summaries_{detail}"}
    expected = [("ok", ""), ("ok", "")]
    if page_fault != "unavailable":
        expected.append(("failure", "native_aibom_report_summaries_result"))
    assert health == expected
