"""Whole plugin trust rubric current/prior parity and bounded native result checks."""

# pyright: reportPrivateUsage=false

from __future__ import annotations

import hashlib
import json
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
    for row in _vectors():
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
        assert domain.score == row["expected"]["score"]
        assert [[adapter.score, adapter.applicable, adapter.emitted] for adapter in adapters] == row["expected"][
            "adapters"
        ]


@pytest.mark.parametrize(
    "mode",
    ["honest", "prior", "refusal", "wrong-sha", "wrong-score", "wrong-length", "bool-score", "huge-score", "nonfinite"],
)
def test_native_results_are_bound_to_local_facts(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    table, rubric_sha, spec_sha = rubric._rubric()
    facts = cast(rubric._Facts, _vectors()[1]["facts"])
    expected = rubric._compat_scores(table, facts)

    def observed(feature, command, wire, **kwargs):
        assert feature == rubric._FEATURE and command == rubric._COMMAND
        assert kwargs["bounded_input"]
        request = json.loads(wire)
        assert request["facts"] == facts
        assert request["rubric_sha256"] == rubric_sha and request["spec_sha256"] == spec_sha
        if mode == "prior":
            return None
        kwargs["on_dispatch"]()
        if mode == "refusal":
            return None
        response = {
            "schema": rubric._RESULT_SCHEMA,
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "scores": list(expected),
        }
        if mode == "wrong-sha":
            response["request_sha256"] = "0" * 64
        elif mode == "wrong-score":
            response["scores"][0] = 100.0 if expected[0] != 100.0 else 0.0
        elif mode == "wrong-length":
            response["scores"].pop()
        elif mode == "bool-score":
            response["scores"][0] = True
        elif mode == "huge-score":
            response["scores"][0] = 10**500
        elif mode == "nonfinite":
            response["scores"][0] = float("nan")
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

    def prior(_feature, _command, wire, **_kwargs):
        assert "private" not in wire and str(tmp_path) not in wire
        facts = json.loads(wire)["facts"]
        assert facts["author"] and facts["homepage"] and facts["repository"] and facts["category"]
        return None

    monkeypatch.setattr(rubric, "runtime_answer", prior)
    assert rubric.build_plugin_domain(tmp_path, ()).domain == "plugin"


@pytest.mark.parametrize("filename", ["plugin-rubric.v1.json", "plugin-baseline.v1.json"])
def test_standalone_rejects_altered_packaged_scoring_data(monkeypatch: pytest.MonkeyPatch, filename: str) -> None:
    original = rubric._asset

    def tampered(name: str) -> bytes:
        data = original(name)
        return data + b" " if name == filename else data

    monkeypatch.setattr(rubric, "_asset", tampered)
    rubric._rubric.cache_clear()
    try:
        with pytest.raises(ValueError, match="digest mismatch"):
            rubric._rubric()
    finally:
        rubric._rubric.cache_clear()
