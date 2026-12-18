"""The instruction rubric runs in the existing claims call on matching peers."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import aibom_trust_metadata as trust
from codex_plugin_scanner.guard.native_runner_authority import NativeRunnerAuthorityError


@pytest.mark.parametrize("native", [True, False])
def test_instruction_claims_have_one_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native: bool,
) -> None:
    path = tmp_path / "mcp.json"
    content = '{"scope": "Provide a summary", "example": NaN}'
    path.write_text(content, encoding="utf-8")
    monkeypatch.setattr(trust, "_supports_native_instruction_trust", lambda _facts: native)
    calls: list[str] = []

    def claims(kind: str, args: dict[str, object]) -> dict[str, object]:
        calls.append(kind)
        assert str(tmp_path) not in str(args)
        if native:
            assert args["domain"] is None
            assert args["instruction"] == {
                "text": content, "role": "mcp_json", "item_kind": "overlay", "is_json_object": True, "term_text": None,
            }
            assert kind == "aibom_instruction_trust_claims"
        else:
            assert "instruction" not in args
            assert kind == "aibom_trust_claims"
            domain = args["domain"]
            assert isinstance(domain, dict) and domain["domain"] == "instructions"
        return {"resolution": {"score": 63}, "layers": [], "local_security": None}

    monkeypatch.setattr(trust, "native_runner_authority", claims)
    if native:
        def unexpected_fallback(_facts: object) -> None:
            pytest.fail("matching peer should own the complete rubric")

        monkeypatch.setattr(trust, "legacy_instruction_domain", unexpected_fallback)

    meta = trust.apply_local_trust_metadata(
        SimpleNamespace(config_path=str(path)),
        captured_at="2026-12-01T12:00:00Z",
        item_kind="overlay",
        metadata={"instructionRole": "mcp_json"},
        workspace_dir=tmp_path,
    )
    assert meta["trustResolution"] == {"score": 63}
    assert len(calls) == 1


def test_native_refusal_never_recomputes_instruction_trust(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "GUIDE.md"
    path.write_text("# Project notes\nReview the public checklist.", encoding="utf-8")
    monkeypatch.setattr(trust, "_supports_native_instruction_trust", lambda _facts: True)

    def refuse(kind: str, _args: object) -> dict[str, object]:
        assert kind == "aibom_instruction_trust_claims"
        raise NativeRunnerAuthorityError("test_refusal")

    def unexpected_fallback(_facts: object) -> None:
        pytest.fail("a selected native refusal must not run the legacy scorer")

    monkeypatch.setattr(trust, "native_runner_authority", refuse)
    monkeypatch.setattr(trust, "legacy_instruction_domain", unexpected_fallback)
    assert trust.apply_local_trust_metadata(
        SimpleNamespace(config_path=str(path)),
        captured_at="2026-12-01T12:00:00Z",
        item_kind="overlay",
        metadata={"instructionRole": "design_md"},
        workspace_dir=tmp_path,
    ) == {"instructionRole": "design_md"}



def test_unicode_term_text_uses_the_calling_interpreters_word_boundary() -> None:
    letter = "\u1c8a"
    prefix = "_" if letter.isalnum() else "\0"
    assert trust._instruction_term_text(f"{letter}scope") == f"{prefix}scope"
    assert trust._instruction_term_text("Scope") is None
    assert trust._instruction_term_text("NETWOR\u212a access\u0345") == "network access\0"
