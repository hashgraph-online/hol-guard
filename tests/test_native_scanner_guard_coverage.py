"""Native projection of declared Guard coverage through the scanner CLI."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner import guard_coverage_bridge as bridge
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.mdm import runtime_request

_FIXTURE = Path(__file__).parent / "fixtures" / "good-plugin"


def _require_native() -> None:
    if runtime_request.runtime_offers(bridge._NATIVE_FEATURE):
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
    _require_native()
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer

    def without_feature(feature: str, *args: object, **kwargs: object) -> dict[str, object] | None:
        return None if feature == bridge._NATIVE_FEATURE else original(feature, *args, **kwargs)

    args = ["scan", str(_FIXTURE), "--format", "json"]
    with monkeypatch.context() as old:
        old.setattr(runtime_request, "runtime_answer", without_feature)
        assert main(args) == 0
        compatible = json.dumps(json.loads(capsys.readouterr().out)["guardCoverage"])

    def unexpected_legacy(_selection: object) -> None:
        pytest.fail("matching native coverage runtime must not fall back")

    monkeypatch.setattr(bridge, "_legacy_projection", unexpected_legacy)
    assert main(args) == 0
    assert json.dumps(json.loads(capsys.readouterr().out)["guardCoverage"]) == compatible


@pytest.mark.parametrize("fault", ["refusal", "malformed", "deep"])
def test_cli_selected_failure_omits_only_coverage(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fault: str
) -> None:
    original: Callable[..., dict[str, object] | None] = runtime_request.runtime_answer
    observed: list[dict[str, object]] = []

    def fail_coverage(
        feature: str, command: str, request: Callable[[], dict[str, object]], **kwargs: object
    ) -> dict[str, object] | None:
        if feature != bridge._NATIVE_FEATURE:
            return original(feature, command, request, **kwargs)
        observed.append(request())
        if fault == "deep":
            raise RecursionError
        if fault == "malformed":
            return {
                "schema": bridge._NATIVE_SCHEMA,
                "coverage": [[{"surface": "prompt", "status": "configured", "claims": []}]],
            }
        return None

    def unexpected_legacy(_selection: object) -> None:
        pytest.fail("a selected runtime failure must not fall back")

    monkeypatch.setattr(runtime_request, "runtime_answer", fail_coverage)
    monkeypatch.setattr(bridge, "_legacy_projection", unexpected_legacy)
    assert main(["scan", str(_FIXTURE), "--format", "json"]) == 0
    output = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert "guardCoverage" not in output
    universal = cast(dict[str, dict[str, object]], output["universal"])
    assert "safetyGate" in universal["decision"]
    assert observed == [{"schema": bridge._NATIVE_SCHEMA, "harnesses": [{"harness": 1, "mask": 2}]}]
