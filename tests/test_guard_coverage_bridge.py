from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.action_runner import _build_step_summary_lines
from codex_plugin_scanner.cli_ui import build_plain_text
from codex_plugin_scanner.ecosystems._json_support import load_json_object
from codex_plugin_scanner.guard_coverage_bridge import _event_matches_surface, build_guard_coverage_bridge
from codex_plugin_scanner.models import CategoryResult, PackageSummary, ScanOptions, ScanResult
from codex_plugin_scanner.reporting import build_json_payload, format_markdown
from codex_plugin_scanner.scanner import scan_plugin

FIXTURES = Path(__file__).parent / "fixtures"


def test_codex_skills_map_to_prompt_coverage() -> None:
    result = scan_plugin(FIXTURES / "good-plugin")

    bridge = build_guard_coverage_bridge(result)

    assert bridge is not None
    assert bridge["schemaVersion"] == "guard-coverage-bridge.v1"
    assert bridge["detectedSurfaces"] == ["prompt"]
    assert bridge["harnesses"][0]["harness"] == "codex"
    assert bridge["harnesses"][0]["coverage"][0]["status"] == "configured"
    assert bridge["harnesses"][0]["coverage"][0]["claims"][0]["event"] == "UserPromptSubmit"


def test_claude_mcp_surface_uses_blocking_pretool_claim() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-01-01T00:00:00Z",
        plugin_dir="plugin",
        ecosystems=("claude",),
        packages=(
            PackageSummary(
                ecosystem="claude",
                package_kind="single-plugin",
                root_path="plugin",
                components=("mcp_servers",),
            ),
        ),
    )

    bridge = build_guard_coverage_bridge(result)

    assert bridge is not None
    harness = bridge["harnesses"][0]
    assert harness["harness"] == "claude-code"
    assert harness["coverage"][0]["surface"] == "mcp_tool"
    assert harness["coverage"][0]["status"] == "configured"
    assert harness["coverage"][0]["claims"][0]["event"] == "PreToolUse"


def test_pretooluse_claims_respect_tool_filters() -> None:
    filtered = {"event": "PreToolUse", "tools": ["Write", "Edit", "MultiEdit"]}
    unfiltered = {"event": "PreToolUse", "tools": []}

    assert not _event_matches_surface(filtered, "mcp_tool")
    assert not _event_matches_surface(unfiltered, "prompt")
    assert _event_matches_surface(unfiltered, "mcp_tool")


def test_non_utf8_manifest_is_treated_as_invalid_json(tmp_path: Path) -> None:
    manifest = tmp_path / "plugin.json"
    manifest.write_bytes(b"\xff")

    assert load_json_object(manifest) == {}


def test_mixed_scan_keeps_surfaces_with_their_ecosystem() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-01-01T00:00:00Z",
        plugin_dir="plugin",
        ecosystems=("claude", "codex"),
        packages=(
            PackageSummary(
                ecosystem="codex",
                package_kind="single-plugin",
                root_path="codex",
                components=("skills",),
            ),
            PackageSummary(
                ecosystem="claude",
                package_kind="single-plugin",
                root_path="claude",
                components=("mcp_servers",),
            ),
        ),
    )

    bridge = build_guard_coverage_bridge(result)

    assert bridge is not None
    by_harness = {harness["harness"]: harness for harness in bridge["harnesses"]}
    assert bridge["detectedSurfaces"] == ["mcp_tool", "prompt"]
    assert [item["surface"] for item in by_harness["codex"]["coverage"]] == ["prompt"]
    assert [item["surface"] for item in by_harness["claude-code"]["coverage"]] == ["mcp_tool"]


def test_bridge_is_omitted_without_runtime_components(tmp_path: Path) -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(),
        timestamp="2026-01-01T00:00:00Z",
        plugin_dir=str(tmp_path),
        ecosystems=("codex",),
        packages=(
            PackageSummary(
                ecosystem="codex",
                package_kind="single-plugin",
                root_path=str(tmp_path),
            ),
        ),
    )

    assert build_guard_coverage_bridge(result) is None


@pytest.mark.parametrize(
    ("ecosystem", "files", "surface"),
    [
        ("mcp", {"mcp.json": '{"mcpServers":{"example":{"url":"https://example.test/mcp"}}}'}, "mcp_tool"),
        ("skill", {"SKILL.md": "---\nname: example\ndescription: An example skill.\n---\nRead the notes.\n"}, "prompt"),
        (
            "agent-plugins",
            {
                "plugin.json": '{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"example"}',
                "mcp.json": '{"mcpServers":{"example":{"url":"https://example.test/mcp"}}}',
            },
            "mcp_tool",
        ),
    ],
)
def test_standalone_scans_show_setup_guidance_without_host_claims(
    tmp_path: Path, ecosystem: str, files: dict[str, str], surface: str
) -> None:
    target = tmp_path / "example"
    target.mkdir()
    for filename, content in files.items():
        (target / filename).write_text(content, encoding="utf-8")
    result = scan_plugin(target, options=ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))

    assert result.ecosystems == (ecosystem,)
    payload = build_json_payload(result)
    bridge = payload["guardCoverage"]
    assert bridge["detectedSurfaces"] == [surface]
    assert bridge["harnesses"] == []
    assert "check the coverage matrix for the host that loads it" in bridge["boundary"]
    assert "Install Guard locally" in format_markdown(result)
    assert "Install Guard locally" in build_plain_text(result)


def test_reports_include_contextual_bridge_only_when_relevant() -> None:
    result = scan_plugin(FIXTURES / "good-plugin")

    payload = build_json_payload(result)
    markdown = format_markdown(result)
    plain_text = build_plain_text(result)
    summary = "\n".join(
        _build_step_summary_lines(
            mode="scan",
            score=str(result.score),
            grade=result.grade,
            grade_label="Excellent",
            max_severity="none",
            findings_total="0",
            report_path="",
            registry_payload_path="",
            submission_issues=[],
            submission_eligible=False,
            guard_coverage=payload["guardCoverage"],
        )
    )

    assert payload["guardCoverage"]["schemaVersion"] == "guard-coverage-bridge.v1"
    assert "## Guard coverage context" in markdown
    assert "Guard coverage context:" in plain_text
    assert "## Guard coverage context" in summary
    assert "does not prove that Guard is installed" in markdown
    assert "https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/harness-claims.md" in summary


def test_package_component_names_are_not_serialized_into_public_json() -> None:
    result = ScanResult(
        score=100,
        grade="A",
        categories=(CategoryResult(name="Security", checks=()),),
        timestamp="2026-01-01T00:00:00Z",
        plugin_dir="plugin",
        ecosystems=("codex",),
        packages=(
            PackageSummary(
                ecosystem="codex",
                package_kind="single-plugin",
                root_path="plugin",
                components=("skills",),
            ),
        ),
    )

    package_payload = build_json_payload(result)["packages"][0]

    assert "components" not in package_payload


def test_full_coverage_report_and_hostless_guidance(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner import guard_coverage_bridge as coverage
    from codex_plugin_scanner.guard.mdm import runtime_request

    result = SimpleNamespace(
        ecosystems=("mcp",), packages=(SimpleNamespace(ecosystem="mcp", components=("mcp_files",)),)
    )
    expected = coverage._build_guard_coverage_bridge_compat(result)
    assert expected is not None
    markdown = coverage.guard_coverage_markdown_lines(expected)
    text = coverage.guard_coverage_text_lines(expected)

    def unselected(*_args, **_kwargs):
        return None

    def selected(feature, command, request, **kwargs):
        assert feature == "native-scanner-guard-coverage-report-v2"
        assert command == "scanner-guard-coverage-report"
        assert kwargs["bounded_input"] and "allow_bundled_helper" not in kwargs
        assert request() == {"schema": coverage._REPORT_SCHEMA, "harnesses": [], "detected": 1, "hostless": True}
        return {"schema": coverage._REPORT_SCHEMA, "report": {"bridge": expected, "markdown": markdown, "text": text}}

    monkeypatch.setattr(runtime_request, "runtime_answer", unselected)
    assert coverage.build_guard_coverage_presentation(result) == (expected, markdown, text)
    monkeypatch.setattr(runtime_request, "runtime_answer", selected)
    assert coverage.build_guard_coverage_presentation(result) == (expected, markdown, text)

    def rejected(_feature, _command, request, **_kwargs):
        assert request() is not None
        return {"schema": coverage._REPORT_SCHEMA, "report": {"bridge": expected}}

    monkeypatch.setattr(runtime_request, "runtime_answer", rejected)

    def unexpected_legacy(_result):
        pytest.fail("selected runtime must not use the compatibility projection")

    monkeypatch.setattr(coverage, "_build_guard_coverage_bridge_compat", unexpected_legacy)
    assert coverage.build_guard_coverage_presentation(result) == (expected, markdown, text)


@pytest.mark.parametrize("fault", ["refusal", "malformed", "deep"])
def test_selected_hostless_failure_keeps_setup_only(monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner import guard_coverage_bridge as coverage
    from codex_plugin_scanner.guard.mdm import runtime_request

    def fail(feature, _command, request, **_kwargs):
        assert feature == coverage._REPORT_FEATURE
        assert request() is not None
        if fault == "deep":
            raise RecursionError
        if fault == "malformed":
            return {"schema": coverage._REPORT_SCHEMA, "report": {"bridge": None}}
        return None

    def unexpected_legacy(_result):
        pytest.fail("selected runtime must not use the compatibility projection")

    monkeypatch.setattr(runtime_request, "runtime_answer", fail)
    monkeypatch.setattr(coverage, "_build_guard_coverage_bridge_compat", unexpected_legacy)
    mcp = SimpleNamespace(ecosystem="mcp", components=("mcp_files",))
    skill = SimpleNamespace(ecosystem="skill", components=("skills",))
    dsh = SimpleNamespace(ecosystem="deepseek-harness", components=("bundle_patches", "clients"))
    for result, surfaces in (
        (SimpleNamespace(ecosystems=("mcp", "skill"), packages=(mcp, skill)), ["mcp_tool", "prompt"]),
        (
            SimpleNamespace(ecosystems=("mcp", "skill", "deepseek-harness"), packages=(mcp, skill, dsh)),
            ["mcp_tool", "prompt", "shell"],
        ),
    ):
        presentation = coverage.build_guard_coverage_presentation(result)
        assert presentation is not None
        assert presentation.bridge["detectedSurfaces"] == surfaces
        assert presentation.bridge["harnesses"] == []
        assert "check the coverage matrix for the host that loads it" in presentation.bridge["boundary"]
        assert "is unavailable; no host-coverage claims were returned" not in presentation.bridge["boundary"]
        assert "Install Guard locally" in "\n".join(presentation.markdown)
        assert "Install Guard locally" in "\n".join(presentation.text)
        assert all(
            "is unavailable; no host-coverage claims were returned" not in "\n".join(lines)
            for lines in (presentation.markdown, presentation.text)
        )
    assert coverage.build_guard_coverage_presentation(
        SimpleNamespace(ecosystems=("deepseek-harness",), packages=(dsh,))
    ) is None
    codex = SimpleNamespace(ecosystem="codex", components=("skills",))
    for result in (
        SimpleNamespace(ecosystems=("codex",), packages=(codex,)),
        SimpleNamespace(ecosystems=("codex", "mcp"), packages=(codex, mcp)),
        SimpleNamespace(ecosystems=("mcp",), packages=(codex, mcp)),
    ):
        unavailable = coverage.build_guard_coverage_presentation(result)
        assert unavailable is not None
        assert unavailable.bridge["harnesses"] == []
        assert "is unavailable; no host-coverage claims were returned" in unavailable.bridge["boundary"]
        assert all(
            "is unavailable; no host-coverage claims were returned" in "\n".join(lines)
            for lines in (unavailable.markdown, unavailable.text)
        )
        if result.packages == (codex, mcp):
            assert "check the coverage matrix for the host that loads it" in unavailable.bridge["boundary"]


@pytest.mark.parametrize("form", ["markdown", "text"])
def test_selected_render_disagreement_withholds_all_host_claims(monkeypatch: pytest.MonkeyPatch, form: str) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner import guard_coverage_bridge as coverage
    from codex_plugin_scanner.guard.mdm import runtime_request

    result = SimpleNamespace(
        ecosystems=("codex",), packages=(SimpleNamespace(ecosystem="codex", components=("skills",)),)
    )
    monkeypatch.setattr(coverage, "_project_coverage", coverage._legacy_projection)
    bridge = coverage._build_guard_coverage_bridge_compat(result)
    assert bridge is not None and bridge["harnesses"]
    markdown = coverage.guard_coverage_markdown_lines(bridge)
    text = coverage.guard_coverage_text_lines(bridge)
    report = {"bridge": bridge, "markdown": markdown, "text": text}

    def answer(feature, _command, request, **_kwargs):
        assert feature == coverage._REPORT_FEATURE
        assert request()["harnesses"]
        return {"schema": coverage._REPORT_SCHEMA, "report": report}

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    monkeypatch.setattr(
        coverage, "_build_guard_coverage_bridge_compat", lambda _result: pytest.fail("selected response retried")
    )
    native = coverage.build_guard_coverage_presentation(result)
    assert native is not None and native.bridge == bridge
    assert native.markdown is markdown and native.text is text
    report[form] = [""]  # Well-shaped, but not a rendering of the validated bridge.
    rejected = coverage.build_guard_coverage_presentation(result)
    assert rejected is not None and rejected.bridge["harnesses"] == []
    assert "is unavailable; no host-coverage claims were returned" in rejected.bridge["boundary"]
    assert rejected.markdown == coverage.guard_coverage_markdown_lines(rejected.bridge)
    assert rejected.text == coverage.guard_coverage_text_lines(rejected.bridge)


def test_bound_native_no_claims_reply_is_not_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner import guard_coverage_bridge as coverage
    from codex_plugin_scanner.guard.mdm import runtime_request

    result = SimpleNamespace(
        ecosystems=("gemini",), packages=(SimpleNamespace(ecosystem="gemini", components=("skills",)),)
    )

    def no_claims(feature, _command, request, **_kwargs):
        assert feature == coverage._REPORT_FEATURE
        assert request()["harnesses"]
        return {"schema": coverage._REPORT_SCHEMA, "report": None}

    monkeypatch.setattr(runtime_request, "runtime_answer", no_claims)
    monkeypatch.setattr(
        coverage, "_build_guard_coverage_bridge_compat", lambda _result: pytest.fail("selected response retried")
    )
    assert coverage.build_guard_coverage_presentation(result) is None


def test_installed_native_coverage_report_matches_compatibility_forms(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner import guard_coverage_bridge as coverage
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers(coverage._REPORT_FEATURE):
        pytest.skip("packaged coverage report helper unavailable")
    monkeypatch.setattr(coverage, "_project_coverage", coverage._legacy_projection)
    expected_fn = coverage._build_guard_coverage_bridge_compat
    for ecosystems, packages in [
        (("mcp",), (("mcp", ("mcp_files",)),)),
        (("codex", "claude"), (("claude", ("mcp_files",)), ("codex", ("skills", "hooks")))),
        (("codex",), (("unknown", ("hooks",)),)),
        ((), ()),
    ]:
        result = SimpleNamespace(
            ecosystems=ecosystems,
            packages=tuple(SimpleNamespace(ecosystem=name, components=components) for name, components in packages),
        )
        expected = expected_fn(result)
        actual = coverage.build_guard_coverage_presentation(result)
        if expected is None:
            assert actual is None
        else:
            assert actual == (
                expected,
                coverage.guard_coverage_markdown_lines(expected),
                coverage.guard_coverage_text_lines(expected),
            )
