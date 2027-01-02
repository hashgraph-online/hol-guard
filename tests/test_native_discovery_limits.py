"""Keep a bounded discovery failure distinct from a negative package marker."""

from pathlib import Path

import pytest

from codex_plugin_scanner.ecosystems.native_projection import (
    NativeEcosystemUnavailableError,
    detect_all,
    parse_adapter,
)
from codex_plugin_scanner.ecosystems.types import Ecosystem


def test_large_manifest_keeps_neighbor_and_explicit_unavailable_candidate(tmp_path: Path) -> None:
    for name in ("oversized", "neighbor"):
        (tmp_path / name).mkdir()
    with (tmp_path / "oversized/package.json").open("wb") as manifest:
        manifest.truncate(256 * 1024 * 1024 + 1)
    (tmp_path / "neighbor/package.json").write_text('{"dsh":{"bundle":{}}}', encoding="utf-8")
    candidates = detect_all(tmp_path, Ecosystem.DEEPSEEK_HARNESS)
    by_name = {candidate.root_path.name: candidate for candidate in candidates}
    assert set(by_name) == {"oversized", "neighbor"}
    assert by_name["neighbor"].required_evidence_unavailable is None
    assert by_name["oversized"].required_evidence_unavailable == "deepseek-manifest-unavailable"
    assert parse_adapter(by_name["neighbor"]).manifest_parse_error is False
    with pytest.raises(NativeEcosystemUnavailableError, match="native_scanner_discovery_evidence_unavailable"):
        parse_adapter(by_name["oversized"])
