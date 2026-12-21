"""Native projection of declared Guard coverage through the scanner CLI."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest
from jsonschema import Draft202012Validator

from codex_plugin_scanner import guard_coverage_bridge as bridge
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.mdm import runtime_request

_FIXTURE = Path(__file__).parent / "fixtures" / "good-plugin"


def _require_native(feature: str = bridge._NATIVE_FEATURE) -> None:
    if runtime_request.runtime_offers(feature):
        return
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        pytest.fail("matching scanner Guard coverage runtime required")
    pytest.skip("matching scanner Guard coverage runtime unavailable")


def test_all_bundled_harness_masks_match_standalone() -> None:
    _require_native()
    for harness in bridge._NATIVE_HARNESSES:
        selected = [
            (harness, tuple(surface for index, surface in enumerate(bridge._NATIVE_SURFACES) if (1 << index) & mask))
            for mask in range(1, 16)
        ]
        expected = bridge._legacy_projection(selected)
        assert json.dumps(bridge._project_coverage(selected)) == json.dumps(expected)


def test_public_cli_native_matches_legacy_order(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _require_native(bridge._REPORT_FEATURE)
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer

    def without_feature(feature: str, *args: object, **kwargs: object) -> dict[str, object] | None:
        if feature in (bridge._NATIVE_FEATURE, bridge._REPORT_FEATURE):
            return None
        return original(feature, *args, **kwargs)

    args = ["scan", str(_FIXTURE), "--format", "json"]
    with monkeypatch.context() as old:
        old.setattr(runtime_request, "runtime_answer", without_feature)
        assert main(args) == 0
        compatible = json.dumps(json.loads(capsys.readouterr().out)["guardCoverage"])

    def unexpected_legacy(_result: object) -> None:
        pytest.fail("matching native report runtime must not fall back")

    monkeypatch.setattr(bridge, "_build_guard_coverage_bridge_compat", unexpected_legacy)
    assert main(args) == 0
    assert json.dumps(json.loads(capsys.readouterr().out)["guardCoverage"]) == compatible


@pytest.mark.parametrize("fault", ["refusal", "malformed", "deep"])
@pytest.mark.parametrize("target", [bridge._NATIVE_FEATURE, bridge._REPORT_FEATURE], ids=["v1", "v2"])
def test_cli_selected_failure_withholds_host_claims(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fault: str, target: str
) -> None:
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer
    observed: list[dict[str, object]] = []

    def fail_coverage(
        feature: str, command: str, request: Callable[[], dict[str, object]], **kwargs: object
    ) -> dict[str, object] | None:
        if feature not in (bridge._NATIVE_FEATURE, bridge._REPORT_FEATURE):
            return original(feature, command, request, **kwargs)
        if feature != target:
            return None
        observed.append(request())
        if fault == "deep":
            raise RecursionError
        if fault == "malformed":
            if target == bridge._REPORT_FEATURE:
                return {"schema": bridge._REPORT_SCHEMA, "report": {"bridge": None, "markdown": [], "text": []}}
            return {
                "schema": bridge._NATIVE_SCHEMA,
                "coverage": [[{"surface": "prompt", "status": "configured", "claims": []}]],
            }
        return None

    def unexpected_legacy(_selection: object) -> None:
        pytest.fail("a selected runtime failure must not fall back")

    monkeypatch.setattr(runtime_request, "runtime_answer", fail_coverage)
    fallback = "_build_guard_coverage_bridge_compat" if target == bridge._REPORT_FEATURE else "_legacy_projection"
    monkeypatch.setattr(bridge, fallback, unexpected_legacy)
    assert main(["scan", str(_FIXTURE), "--format", "json"]) == 0
    output = cast(dict[str, object], json.loads(capsys.readouterr().out))
    if target == bridge._REPORT_FEATURE:
        coverage = cast(dict[str, object], output["guardCoverage"])
        assert coverage["harnesses"] == []
        assert coverage["detectedSurfaces"] == ["prompt"]
        assert "is unavailable; no host-coverage claims were returned" in str(coverage["boundary"])
        schema = json.loads((Path(__file__).parents[1] / "schemas/scan-result.v1.json").read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(output)
    else:
        # Preserve the earlier v1 compatibility behavior.
        assert "guardCoverage" not in output
    universal = cast(dict[str, dict[str, object]], output["universal"])
    assert "safetyGate" in universal["decision"]
    expected: dict[str, object] = {"schema": bridge._NATIVE_SCHEMA, "harnesses": [{"harness": 1, "mask": 2}]}
    if target == bridge._REPORT_FEATURE:
        expected.update(schema=bridge._REPORT_SCHEMA, detected=2, hostless=False)
    assert observed == [expected]
