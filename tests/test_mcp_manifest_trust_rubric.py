"""Complete MCP manifest trust projection preserves historical score and emission."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from codex_plugin_scanner import trust_mcp_scoring as scoring
from codex_plugin_scanner.checks.manifest_native import NativeManifestValidationError
from codex_plugin_scanner.models import CategoryResult, CheckResult


def _categories() -> tuple[CategoryResult, ...]:
    return (
        CategoryResult(
            "Security",
            (
                CheckResult("No dangerous MCP commands", True, -2, 4, "synthetic"),
                CheckResult("MCP remote transports are hardened", True, 1, 3, "synthetic"),
            ),
        ),
    )


@pytest.mark.parametrize(
    "mode", ["prior", "honest", "before-dispatch", "lost", "wrong-hash", "wrong-score", "bool-score"]
)
def test_manifest_rubric_is_bound_and_preserves_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {"PRIVATE-label": {"command": "PRIVATE-command", "args": ["PRIVATE-arg"]}},
                "remotes": [{"url": "https://example.invalid/private-path"}],
            }
        ),
        encoding="utf-8",
    )
    calls = 0

    def answer(feature, command, build, **options):
        nonlocal calls
        calls += 1
        assert feature == "native-scanner-mcp-manifest-trust-v1"
        assert command == "scanner-mcp-manifest-trust"
        assert options["bounded_input"]
        if mode == "prior":
            return None
        wire = build()
        facts = json.loads(wire)["facts"]
        assert facts == {
            "parse_valid": True,
            "execution_score": 0,
            "transport_score": 3333,
            "named": True,
            "endpoint": True,
            "shape": True,
        }
        assert "PRIVATE" not in wire and "example.invalid" not in wire and str(tmp_path) not in wire
        if mode == "before-dispatch":
            return None
        options["on_dispatch"]()
        if mode == "lost":
            return None
        scores: list[object] = [10000, 0, 3333, 10000, 10000, 10000]
        reply = {
            "schema": "guard.scanner-mcp-manifest-trust-result.v1",
            "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
            "scores": scores,
        }
        if mode == "wrong-hash":
            reply["request_sha256"] = "0" * 64
        elif mode == "wrong-score":
            scores[1] = None
        elif mode == "bool-score":
            scores[1] = False
        return reply

    monkeypatch.setattr(scoring, "runtime_answer", answer)
    if mode in {"prior", "honest"}:
        result = scoring.build_mcp_domain(tmp_path, _categories())
        assert result is not None
        assert [a.score for a in result.adapters] == [100.0, 0.0, 33.33, 100.0, 100.0, 100.0]
        assert all(a.emitted and a.included_in_denominator for a in result.adapters)
        assert (
            result.adapters[1].components[0].rationale
            == "Execution safety follows the scanner's dangerous-command check."
        )
    else:
        with pytest.raises(NativeManifestValidationError):
            scoring.build_mcp_domain(tmp_path, _categories())
    assert calls == 1


@pytest.mark.parametrize("content", ["{", "[]", "{}"])
def test_false_boolean_scores_are_not_emitted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str) -> None:
    (tmp_path / ".mcp.json").write_text(content, encoding="utf-8")
    monkeypatch.setattr(scoring, "runtime_answer", lambda *_a, **_k: None)
    result = scoring.build_mcp_domain(tmp_path, ())
    assert result is not None
    expected = content == "{}"
    assert [a.emitted for a in result.adapters] == [expected, True, True, False, False, expected]
    assert [a.score for a in result.adapters] == [
        100.0 if expected else 0.0,
        0.0,
        0.0,
        0.0,
        0.0,
        100.0 if expected else 0.0,
    ]


def test_absent_manifest_never_selects_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*_a, **_k):
        pytest.fail("No manifest, no trust rubric request")

    monkeypatch.setattr(scoring, "runtime_answer", unexpected)
    assert scoring.build_mcp_domain(tmp_path, ()) is None


@pytest.mark.parametrize("filename", ["mcp-manifest-rubric.v1.json", "mcp-baseline.v1.json"])
def test_manifest_rubric_rejects_changed_package_asset(filename: str, monkeypatch: pytest.MonkeyPatch) -> None:
    original = scoring.read_trust_asset

    def tampered(name: str) -> bytes:
        raw = original(name)
        return raw + b" " if name == filename else raw

    monkeypatch.setattr(scoring, "read_trust_asset", tampered)
    scoring._manifest_rubric.cache_clear()
    try:
        with pytest.raises(ValueError, match="digest mismatch"):
            scoring._manifest_rubric()
    finally:
        scoring._manifest_rubric.cache_clear()


def test_inventory_materialization_does_not_select_an_additional_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"a": {"command": "fixture"}, "b": {"command": "fixture"}}}))
    monkeypatch.setattr(scoring, "runtime_answer", lambda *_a, **_k: None)
    expected = scoring.build_mcp_domain(tmp_path, ())
    assert expected is not None

    def unexpected(*_a, **_k):
        pytest.fail("Inventory must not start a separate manifest-rubric process")

    monkeypatch.setattr(scoring, "runtime_answer", unexpected)
    assert scoring.build_mcp_domain(tmp_path, (), native=False) == expected
    assert scoring.build_mcp_domain(tmp_path, (), native=False) == expected
