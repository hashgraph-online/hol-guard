"""Shared instruction trust rubric preserves previous-runtime report semantics."""

# pyright: reportPrivateUsage=false
from __future__ import annotations

import copy
import dataclasses
import json
from pathlib import Path

import pytest

from codex_plugin_scanner import trust_instruction_scoring as rubric
from codex_plugin_scanner import trust_specs

VECTORS = Path(__file__).parents[1] / "rust/crates/guard-runtime/testdata/aibom_trust_claims"


def test_instruction_rubric_matches_all_frozen_python_domains(tmp_path: Path) -> None:
    cases = [
        case
        for name in ("instruction_domain_vectors.json", "instruction_word_boundary_vectors.json")
        for case in json.loads((VECTORS / name).read_text(encoding="utf-8"))
    ]
    assert len(cases) == 23
    for case in cases:
        path = tmp_path / case["filename"]
        path.write_bytes(case["text"].encode())
        domain = rubric.build_instruction_domain(path, role=case["role"], item_kind=case["item_kind"])
        # Files are read with universal newlines, so compare the exact frozen
        # facts directly as well as the public file route's absence behavior.
        if case["expected"] is None:
            assert domain is None
            continue
        facts = rubric.InstructionTrustInput(case["text"], case["is_json_object"], case["role"], case["item_kind"])
        expected = case["expected"]
        # Unicode 16 assigned U+1C8A as a Cyrillic letter. Previous-runtime
        # Python uses the interpreter's Unicode database for word boundaries.
        # The existing native oracle deliberately remains fixed at Unicode 15.
        if case["case"] == "interpreter Unicode 15 treats U+1C8A as a nonword" and "\u1c8a".isalnum():
            expected = copy.deepcopy(expected)
            expected["score"] = 32.75
            scope = expected["adapters"][1]
            scope["score"] = 35.0
            scope["components"][0] = {
                "key": "score",
                "score": 35.0,
                "rationale": "Instruction content does not clearly state scope or purpose.",
                "evidence": [],
            }
        assert json.loads(json.dumps(dataclasses.asdict(rubric.legacy_instruction_domain(facts)))) == expected


def test_standalone_rubric_rejects_corrupt_data_and_accepts_crlf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "instruction-rubric.v1.json"
    target = tmp_path / "guard/contracts/data/trust" / name
    target.parent.mkdir(parents=True)
    raw = trust_specs.read_trust_asset(name)
    target.write_bytes(raw.replace(b"\n", b"\r\n"))
    facts = rubric.InstructionTrustInput("# Scope\nNever disclose secrets.", False, "agents_md", "agent")
    expected = rubric.legacy_instruction_domain(facts)
    monkeypatch.setattr(trust_specs, "files", lambda _package: tmp_path)
    rubric._rubric.cache_clear()
    try:
        assert rubric.legacy_instruction_domain(facts) == expected
        target.write_bytes(raw + b" ")
        rubric._rubric.cache_clear()
        with pytest.raises(ValueError, match="digest mismatch"):
            rubric.legacy_instruction_domain(facts)
    finally:
        rubric._rubric.cache_clear()


def test_instruction_baseline_provenance_and_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    filename = "instruction-baseline.v1.json"
    raw = trust_specs.read_trust_asset(filename)
    target = tmp_path / "guard/contracts/data/trust" / filename
    target.parent.mkdir(parents=True)
    target.write_bytes(raw.replace(b"\n", b"\r\n"))
    monkeypatch.setattr(trust_specs, "files", lambda _package: tmp_path)
    assert (
        trust_specs._read_packaged_trust_spec(filename, expected_sha256=trust_specs.INSTRUCTION_SPEC_SHA256)
        == trust_specs.INSTRUCTION_TRUST_SPEC
    )
    target.write_bytes(raw + b" ")
    with pytest.raises(ValueError, match="digest mismatch"):
        trust_specs._read_packaged_trust_spec(filename, expected_sha256=trust_specs.INSTRUCTION_SPEC_SHA256)
