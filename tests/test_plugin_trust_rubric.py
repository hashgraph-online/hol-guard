"""Whole plugin trust rubric current/prior parity and bounded native result checks."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner import trust_plugin_scoring as rubric
from codex_plugin_scanner.checks.manifest_native import NativeManifestValidationError
from codex_plugin_scanner.trust_helpers import build_adapter_score, build_domain_score
from codex_plugin_scanner.trust_specs import PLUGIN_TRUST_SPEC

ROOT = Path(__file__).resolve().parents[1] / "rust/crates/guard-runtime/testdata"


def _vectors():
    rows = [
        row
        for index in range(1, 5)
        for row in json.loads((ROOT / f"plugin_trust_rubric_{index}.json").read_text(encoding="utf-8"))
    ]
    assert len(rows) == 240
    return rows


def test_every_historical_plugin_domain_matches_rubric() -> None:
    table, _, _ = rubric._rubric()
    for index, row in enumerate(_vectors()):
        scores = rubric._compat_scores(table, cast(rubric._Facts, row["facts"]))
        adapters = tuple(
            build_adapter_score(
                spec,
                component_scores={"score": score} if score is not None else None,
                rationales={"score": adapter["rationale"]},
                applicable=score is not None,
            )
            for spec, adapter, score in zip(PLUGIN_TRUST_SPEC.adapters, table["adapters"], scores, strict=True)
        )
        domain = build_domain_score(domain="plugin", spec=PLUGIN_TRUST_SPEC, adapters=adapters)
        # CPython < 3.12 uses ordinary float summation. The historical
        # domain materializer gives 48.72 for this vector instead of 48.71.
        expected = row["expected"]
        expected_score = (
            expected.get("score_python310_311", expected["score"]) if sys.version_info < (3, 12) else expected["score"]
        )
        assert domain.score == expected_score, f"historical vector {index}"
        assert [[adapter.score, adapter.applicable, adapter.emitted] for adapter in adapters] == row["expected"][
            "adapters"
        ]


@pytest.mark.parametrize(
    "mode",
    [
        "honest",
        "prior",
        "pre-dispatch-timeout",
        "refusal",
        "wrong-sha",
        "wrong-score",
        "wrong-length",
        "bool-score",
        "huge-score",
        "nonfinite",
    ],
)
def test_native_results_are_bound_to_local_facts(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    table, rubric_sha, spec_sha = rubric._rubric()
    facts = cast(rubric._Facts, _vectors()[1]["facts"])
    expected = rubric._compat_scores(table, facts)

    def observed(feature, command, build, **kwargs):
        assert feature == rubric._FEATURE and command == rubric._COMMAND
        assert kwargs["bounded_input"]
        if mode == "prior":
            return None
        wire = build()
        request = json.loads(wire)
        assert request["facts"] == facts
        assert request["rubric_sha256"] == rubric_sha and request["spec_sha256"] == spec_sha
        if mode == "pre-dispatch-timeout":
            return None
        kwargs["on_dispatch"]()
        if mode == "refusal":
            return None
        scores: list[object] = list(expected)
        response = {
            "schema": rubric._RESULT_SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "scores": scores,
        }
        if mode == "wrong-sha":
            response["request_sha256"] = "0" * 64
        elif mode == "wrong-score":
            scores[0] = 100.0 if expected[0] != 100.0 else 0.0
        elif mode == "wrong-length":
            scores.pop()
        elif mode == "bool-score":
            scores[0] = True
        elif mode == "huge-score":
            scores[0] = 10**500
        elif mode == "nonfinite":
            scores[0] = float("nan")
        return response

    monkeypatch.setattr(rubric, "runtime_answer", observed)
    if mode in {"honest", "prior"}:
        assert rubric._native_scores(table, facts, rubric_sha, spec_sha) == expected
    else:
        with pytest.raises(NativeManifestValidationError):
            rubric._native_scores(table, facts, rubric_sha, spec_sha)


def test_plugin_facts_do_not_expose_manifest_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin/plugin.json").write_text(
        json.dumps(
            {
                "name": "synthetic-private-name",
                "author": {"name": "synthetic-private-author"},
                "homepage": "https://private.example.invalid",
                "repository": "https://private.example.invalid/repo",
                "keywords": ["synthetic-private-keyword"],
                "interface": {"category": "synthetic-private-category"},
            }
        ),
        encoding="utf-8",
    )

    def selected(_feature, _command, build, **kwargs):
        wire = build()
        assert "private" not in wire and str(tmp_path) not in wire
        facts = json.loads(wire)["facts"]
        assert facts["author"] and facts["homepage"] and facts["repository"] and facts["category"]
        kwargs["on_dispatch"]()
        table, _, _ = rubric._rubric()
        return {
            "schema": rubric._RESULT_SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "scores": rubric._compat_scores(table, facts),
        }

    monkeypatch.setattr(rubric, "runtime_answer", selected)
    assert rubric.build_plugin_domain(tmp_path, ()).domain == "plugin"


@pytest.mark.parametrize("filename", ["plugin-rubric.v1.json", "plugin-baseline.v1.json"])
def test_standalone_rejects_altered_packaged_scoring_data(monkeypatch: pytest.MonkeyPatch, filename: str) -> None:
    original = rubric.read_trust_asset

    def tampered(name: str) -> bytes:
        data = original(name)
        return data + b" " if name == filename else data

    monkeypatch.setattr(rubric, "read_trust_asset", tampered)
    rubric._rubric.cache_clear()
    try:
        with pytest.raises(ValueError, match="digest mismatch"):
            rubric._rubric()
    finally:
        rubric._rubric.cache_clear()


def test_static_scan_can_omit_report_only_rubric(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace

    from codex_plugin_scanner.models import ScanOptions
    from codex_plugin_scanner.scanner import scan_plugin

    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin/plugin.json").write_text(
        json.dumps({"name": "synthetic-plugin", "version": "1.0.0", "description": "Synthetic plugin"}),
        encoding="utf-8",
    )
    options = ScanOptions(ecosystem="codex", cisco_skill_scan="off", cisco_mcp_scan="off")
    baseline = scan_plugin(tmp_path, options)
    assert baseline.trust_report is not None

    def refuse(*args, **kwargs):
        kwargs["on_dispatch"]()
        return None

    monkeypatch.setattr(rubric, "runtime_answer", refuse)
    with pytest.raises(NativeManifestValidationError):
        scan_plugin(tmp_path, options)
    compared = scan_plugin(tmp_path, replace(options, include_trust=False))
    # Only the optional report and timestamps differ; checks and protection stay identical.
    assert compared == replace(baseline, timestamp=compared.timestamp, trust_report=None)


@pytest.mark.parametrize("with_cisco", [False, True])
def test_inventory_rubric_refusal_does_not_publish_a_trust_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, with_cisco: bool
) -> None:
    from types import SimpleNamespace

    from codex_plugin_scanner.guard import aibom_trust_metadata
    from codex_plugin_scanner.guard.inventory_cisco import CiscoInventoryRun

    (tmp_path / ".codex-plugin").mkdir()
    (tmp_path / ".codex-plugin/plugin.json").write_text(
        json.dumps({"name": "synthetic-plugin", "version": "1.0.0"}), encoding="utf-8"
    )
    calls = 0

    def refuse(*_args, **kwargs):
        nonlocal calls
        calls += 1
        kwargs["on_dispatch"]()
        return None

    monkeypatch.setattr(rubric, "runtime_answer", refuse)
    cisco_runs = (
        (CiscoInventoryRun("cisco-skill-scanner", "enabled", "Fixture scan", (), 1, {"_targetPath": str(tmp_path)}),)
        if with_cisco
        else ()
    )
    observed_claims = []
    expected_layer = {"layerType": "cisco_skill"}

    def claim(**kwargs):
        assert with_cisco and kwargs["domain"] is None
        assert kwargs["instruction"] is None and kwargs["mcp_surface"] is None
        assert len(kwargs["cisco_layers"]) == 1
        assert kwargs["cisco_layers"][0]["scanner"] == "skill"
        assert str(tmp_path) not in json.dumps(kwargs["cisco_layers"])
        observed_claims.append(kwargs)
        return {"resolution": None, "local_security": None, "layers": [expected_layer]}

    monkeypatch.setattr(aibom_trust_metadata, "_native_trust_claims", claim)
    metadata = aibom_trust_metadata.apply_local_trust_metadata(
        SimpleNamespace(config_path=str(tmp_path)),
        captured_at="2026-06-10T12:00:00Z",
        item_kind="plugin",
        metadata={"name": "synthetic-plugin", "trustResolution": {"trustScore": 100}},
        workspace_dir=tmp_path,
        cisco_runs=cisco_runs,
    )
    assert calls == 1 and len(observed_claims) == int(with_cisco)
    assert metadata["name"] == "synthetic-plugin" and "trustResolution" not in metadata
    if with_cisco:
        assert metadata["trustLayers"] == [expected_layer]
    else:
        assert "trustLayers" not in metadata
