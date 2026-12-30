"""Complete public guidance selection preserves historical report text and unknown-ID privacy."""

import hashlib
import json

import pytest

from codex_plugin_scanner.rules import native_guidance
from codex_plugin_scanner.rules.guidance_table import guidance_table


@pytest.mark.parametrize(
    "mode", ["prior", "selected", "predispatch", "lost", "wrong_digest", "wrong_text", "wrong_order", "wrong_type"]
)
def test_public_guidance_projection(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    table = guidance_table()
    known = sorted(set(table["package"]) | set(table["analyzer"]) | set(table["specs"]))
    expected = {rule: native_guidance._known(rule) for rule in known}
    calls = []

    def transport(feature, command, prepare, **options):
        assert feature == "native-scanner-rule-guidance-v1"
        assert command == "scanner-rule-guidance"
        calls.append(feature)
        if mode == "prior":
            return None
        request = prepare()
        assert "private-unknown" not in request
        assert json.loads(request)["rules"] == known
        if mode == "predispatch":
            return None
        options["on_dispatch"]()
        if mode == "lost":
            return None
        rows = [[rule, *expected[rule]] for rule in known]
        digest = hashlib.sha256(request.encode("ascii")).hexdigest()
        if mode == "wrong_digest":
            digest = "0" * 64
        elif mode == "wrong_text":
            rows[0][1] = "false safe example"
        elif mode == "wrong_order":
            rows.reverse()
        elif mode == "wrong_type":
            rows[0][4] = 0
        return {"schema": "guard.scanner-guidance-result.v1", "request_sha256": digest, "rows": rows}

    monkeypatch.setattr(native_guidance, "runtime_answer", transport)
    if mode != "prior":

        def forbidden(*args, **kwargs):
            pytest.fail("Selected native guidance used the Python selector")

        monkeypatch.setattr(native_guidance, "_known", forbidden)
    if mode in ("prior", "selected"):
        assert native_guidance.project_guidance([*known, "private-unknown", known[0]]) == expected
    else:
        with pytest.raises(ValueError):
            native_guidance.project_guidance([*known, "private-unknown", known[0]])
    assert len(calls) == 1


def test_public_rule_guidance_manifest_matches_live_registry() -> None:
    from codex_plugin_scanner.rules import registry

    table = guidance_table()
    assert table["docs_root"] == registry._DOC_ROOT
    assert table["published"] == registry._PUBLISHED_RULE_LINKS_BY_ID
    assert table["specs"] == {
        rule.rule_id: [rule.safe_example, rule.dangerous_example, rule.docs_url, rule.fixable]
        for rule in registry.RULE_SPECS
    }


@pytest.mark.parametrize("mode", ["valid", "duplicate", "deep"])
def test_ambiguous_report_guidance_native_json_refuses(monkeypatch: pytest.MonkeyPatch, tmp_path, mode: str) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import native_runtime

    expected = native_guidance._known("README_MISSING")
    binary = tmp_path / "synthetic-runtime"
    calls = []
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda **kwargs: SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=binary),
            capabilities=SimpleNamespace(features=("native-scanner-rule-guidance-v1",)),
        ),
    )

    def process(path, args, **kwargs):
        assert path == binary and args == ("scanner-rule-guidance", "--stdin")
        calls.append(args)
        reply = json.dumps(
            {
                "schema": "guard.scanner-guidance-result.v1",
                "request_sha256": hashlib.sha256(kwargs["input_text"].encode("ascii")).hexdigest(),
                "rows": [["README_MISSING", *expected]],
            },
            separators=(",", ":"),
        )
        if mode == "duplicate":
            return reply.replace('"rows":', '"rows":[],"rows":', 1)
        if mode == "deep":
            return '{"rows":' + "[" * 1800 + "null" + "]" * 1800 + "}"
        return reply

    def forbidden(*args, **kwargs):
        pytest.fail("Selected guidance attempted the compatibility path")

    monkeypatch.setattr(native_runtime, "_run_native_process", process)
    monkeypatch.setattr(native_guidance, "_known", forbidden)
    if mode == "valid":
        assert native_guidance.project_guidance(["README_MISSING"]) == {"README_MISSING": expected}
    else:
        with pytest.raises(ValueError):
            native_guidance.project_guidance(["README_MISSING"])
    assert calls == [("scanner-rule-guidance", "--stdin")]


@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_selected_guidance_failure_leaves_prior_report(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys, output_format
) -> None:
    from codex_plugin_scanner import cli

    plugin = tmp_path / "synthetic-plugin"
    manifest = plugin / ".codex-plugin/plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name":"synthetic","version":"1.0.0","description":"Fixture"}', encoding="utf-8")
    target = tmp_path / "prior-report"
    target.write_text("prior report", encoding="utf-8")

    def refuse(feature, command, prepare, **options):
        assert isinstance(prepare(), str)
        options["on_dispatch"]()
        return None

    monkeypatch.setattr(native_guidance, "runtime_answer", refuse)
    assert cli.main([str(plugin), "--format", output_format, "--output", str(target)]) == 2
    assert target.read_text(encoding="utf-8") == "prior report"
    captured = capsys.readouterr()
    assert "Selected native scanner rule guidance unavailable" in captured.err
    assert "Report written" not in captured.out


@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_action_guidance_failure_uses_existing_report_error(
    tmp_path, monkeypatch: pytest.MonkeyPatch, output_format
) -> None:
    from codex_plugin_scanner.action_report_native import NativeActionReportError
    from codex_plugin_scanner.action_scan_reports import prepare_action_scan_reports
    from codex_plugin_scanner.models import Finding, ScanResult, Severity

    finding = Finding("README_MISSING", Severity.LOW, "best-practices", "Fixture", "Synthetic")
    scan = ScanResult(90, "A", (), "2026-01-01T00:00:00Z", str(tmp_path), findings=(finding,))
    sidecar = tmp_path / "prior.json"
    sidecar.write_text("prior report", encoding="utf-8")

    def refuse(feature, command, prepare, **options):
        prepare()
        options["on_dispatch"]()
        return None

    monkeypatch.setattr(native_guidance, "runtime_answer", refuse)
    with pytest.raises(NativeActionReportError, match="Selected native scanner rule guidance unavailable"):
        prepare_action_scan_reports(
            scan,
            output_format=output_format,
            profile="default",
            policy_pass=True,
            raw_score=90,
            release_baseline=None,
            workspace=str(tmp_path),
            include_annotations=False,
            universal_output=str(sidecar),
        )
    assert sidecar.read_text(encoding="utf-8") == "prior report"


@pytest.mark.parametrize("output_format", ["text", "markdown"])
def test_baseline_only_does_not_dispatch_extra_guidance(
    tmp_path, monkeypatch: pytest.MonkeyPatch, output_format
) -> None:
    from codex_plugin_scanner.action_scan_reports import prepare_action_scan_reports
    from codex_plugin_scanner.models import Finding, ScanResult, Severity
    from codex_plugin_scanner.reporting import build_json_payload

    rules = sorted(guidance_table()["analyzer"])[:11]
    findings = tuple(Finding(rule, Severity.INFO, "synthetic", "Fixture", "Synthetic") for rule in rules)
    scan = ScanResult(90, "A", (), "2026-01-01T00:00:00Z", str(tmp_path), findings=findings)
    monkeypatch.setattr(native_guidance, "runtime_answer", lambda *args, **kwargs: None)
    baseline = build_json_payload(scan)
    calls = []

    def transport(feature, command, make, **options):
        calls.append(json.loads(make())["rules"])
        options["on_dispatch"]()
        raise native_guidance.NativeRuleGuidanceError("synthetic report unavailable")

    monkeypatch.setattr(native_guidance, "runtime_answer", transport)
    if output_format == "text":
        result, _ = prepare_action_scan_reports(
            scan,
            output_format=output_format,
            profile="default",
            policy_pass=True,
            raw_score=90,
            release_baseline=baseline,
            workspace=str(tmp_path),
            include_annotations=False,
            universal_output="",
        )
        assert result and not calls
    else:
        from codex_plugin_scanner.action_report_native import NativeActionReportError

        with pytest.raises(NativeActionReportError):
            prepare_action_scan_reports(
                scan,
                output_format=output_format,
                profile="default",
                policy_pass=True,
                raw_score=90,
                release_baseline=baseline,
                workspace=str(tmp_path),
                include_annotations=False,
                universal_output="",
            )
        assert calls == [rules[:10]]


def test_stop_does_not_run_prior_guidance(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(native_guidance, "native_process_stop_requested", lambda: True)

    def forbidden(*args, **kwargs):
        pytest.fail("Cancellation attempted to render a report")

    monkeypatch.setattr(native_guidance, "_known", forbidden)
    monkeypatch.setattr(native_guidance, "runtime_answer", forbidden)
    with pytest.raises(native_guidance.NativeRuleGuidanceError, match="report stopped"):
        native_guidance.project_guidance(["README_MISSING"])


def test_stop_between_status_and_dispatch_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    stopped = False

    def transport(*args, **kwargs):
        nonlocal stopped
        stopped = True
        return None

    monkeypatch.setattr(native_guidance, "native_process_stop_requested", lambda: stopped)
    monkeypatch.setattr(native_guidance, "runtime_answer", transport)
    with pytest.raises(native_guidance.NativeRuleGuidanceError, match="report stopped"):
        native_guidance.project_guidance(["README_MISSING"])
