"""The native MCP surface rubric and supported standalone materializer agree."""

# pyright: reportPrivateUsage=false
from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from codex_plugin_scanner import trust_mcp_scoring as rubric
from codex_plugin_scanner import trust_specs

_VECTORS = Path(__file__).parents[1] / "rust/crates/guard-runtime/testdata/aibom_trust_claims"


def test_complete_surface_rubric_matches_historical_domains() -> None:
    rows = json.loads((_VECTORS / "mcp_surface_rubric_vectors.json").read_text(encoding="utf-8"))
    assert len(rows) == 36
    for row in rows:
        wire = row["facts"]
        facts = rubric.McpSurfaceFacts(
            wire["label"],
            wire["has_command"],
            wire["has_endpoint"],
            wire["secure_endpoint"],
            "" if wire["transport"] == "undeclared" else wire["transport"],
        )
        if row["expected"] is None:
            assert rubric.build_mcp_surface_domain(name="", command=None, url=None, transport=facts.transport) is None
            continue
        domain = rubric.build_mcp_surface_domain_from_facts(facts)
        assert json.loads(json.dumps(dataclasses.asdict(domain))) == row["expected"]


def test_packaged_surface_rubric_rejects_altered_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "guard/contracts/data/trust/mcp-surface-rubric.v1.json"
    raw = trust_specs.files("codex_plugin_scanner").joinpath(name).read_bytes()
    target = tmp_path / name
    target.parent.mkdir(parents=True)
    target.write_bytes(raw.replace(b"\n", b"\r\n"))
    facts = rubric.McpSurfaceFacts("Café Notes", True, False, False, "stdio")
    expected = rubric.build_mcp_surface_domain_from_facts(facts)
    monkeypatch.setattr(trust_specs, "files", lambda _name: tmp_path)
    rubric._surface_rubric.cache_clear()
    try:
        assert rubric.build_mcp_surface_domain_from_facts(facts) == expected
        target.write_bytes(raw + b" ")
        rubric._surface_rubric.cache_clear()
        with pytest.raises(ValueError, match="digest mismatch"):
            rubric.build_mcp_surface_domain_from_facts(facts)
    finally:
        rubric._surface_rubric.cache_clear()
