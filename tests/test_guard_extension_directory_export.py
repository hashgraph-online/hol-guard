"""The public artifact describes native source, never changes its authority."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.extension_builder.errors import BuilderError
from tests.extension_builder_support import REPOSITORY
from tests.support.extension_directory import bounded_extensions, copy_projected_contribution_sources

spec = importlib.util.spec_from_file_location(
    "guard_directory_export", REPOSITORY / "scripts/export_extension_directory.py"
)
assert spec and spec.loader
exporter = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = exporter
spec.loader.exec_module(exporter)


@pytest.fixture(autouse=True)
def legacy_inventory(monkeypatch):
    monkeypatch.setattr(exporter, "native_extensions", bounded_extensions)


def test_export_is_deterministic(tmp_path: Path) -> None:
    root = copy_sources(tmp_path)
    first = exporter.render_directory(root)
    assert first == exporter.render_directory(root)
    payload = json.loads(first)
    assert payload["schemaVersion"] == "guard.extension-directory.v1"
    ids = [row["id"] for row in payload["entries"]]
    assert ids == sorted(set(ids))
    v2 = exporter.render_directory_v2(root)
    assert v2 == exporter.render_directory_v2(root)
    assert json.loads(v2)["schemaVersion"] == "guard.extension-directory.v2"


def test_paired_directory_render_uses_one_validated_source_snapshot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source_calls = 0
    listing_calls = 0
    original_sources = exporter._sources
    original_listings = exporter._listings

    def sources(root: Path) -> dict[str, tuple[str, dict[str, object], str]]:
        nonlocal source_calls
        source_calls += 1
        return original_sources(root)

    def listings(
        root: Path, sources: dict[str, tuple[str, dict[str, object], str]]
    ) -> dict[str, tuple[str, dict[str, object], str]]:
        nonlocal listing_calls
        listing_calls += 1
        return original_listings(root, sources)

    monkeypatch.setattr(exporter, "_sources", sources)
    monkeypatch.setattr(exporter, "_listings", listings)
    rendered = exporter.render_directories(copy_sources(tmp_path))
    assert (source_calls, listing_calls) == (1, 1)
    v1 = json.loads(rendered[exporter.OUTPUT_V1])
    v2 = json.loads(rendered[exporter.OUTPUT_V2])
    assert v1["schemaVersion"] == "guard.extension-directory.v1"
    assert v2["schemaVersion"] == "guard.extension-directory.v2"
    assert {row["runtimeExtensionId"] for row in v1["entries"]} == {row["runtimeExtensionId"] for row in v2["entries"]}


def test_every_native_extension_appears_once_with_unchanged_authority(tmp_path: Path) -> None:
    root = copy_sources(tmp_path)
    native = {row.extension_id: row for row in exporter.native_extensions()}
    entries = exporter.export_directory(root)["entries"]
    assert {row["runtimeExtensionId"] for row in entries} == set(native)
    for row in entries:
        extension = native[row["runtimeExtensionId"]]
        assert row["trustClass"] == extension.trust_class
        assert row["ruleCount"] == len(extension.rules)
        assert row["permissionCount"] == len(extension.permissions)
        assert len(row["operations"]) == len(extension.rules)
        assert (row["claimPolicy"] == "provenance") == (row["trustClass"] == "external")
        if row["claimPolicy"] == "provenance":
            assert row["protectionModel"] == "external-opt-in"
            assert row["sourcePath"].startswith("contributions/")
            assert row["contributionDigest"].startswith("sha256:")
        assert "enabled" not in row and "safe" not in row and "rating" not in row
    for row in exporter.export_directory_v2(root)["entries"]:
        assert "contributors" in row and "listing" in row and "authoringSource" in row
        if row["kind"] == "command":
            assert row["authoringSource"]["path"].endswith(f"/{row['id']}.json")
            assert row["authoringSource"]["byteDigest"].startswith("sha256:")
        else:
            assert row["authoringSource"] is None


def test_mcp_entry_preserves_contribution_identity_and_inheritance(tmp_path: Path) -> None:
    entries = exporter.export_directory(copy_sources(tmp_path))["entries"]
    row = next(row for row in entries if row["id"] == "mcp.filesystem")
    assert row["runtimeExtensionId"] == "command.mcp-filesystem"
    assert row["kind"] == "mcp"
    assert row["toolStates"][-1] == {"name": "other", "state": "inherit"}
    assert "command.mcp-filesystem" not in {entry["id"] for entry in entries}


def copy_sources(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    copy_projected_contribution_sources(REPOSITORY, root)
    (root / "contributions/extension-listings").mkdir()
    return root


def test_orphan_or_authoritative_listing_is_rejected(tmp_path: Path) -> None:
    root = copy_sources(tmp_path)
    path = root / "contributions/extension-listings/command.orphan.json"
    path.write_text("{}")
    with pytest.raises(ValueError, match="existing external"):
        exporter.export_directory(root)
    path.unlink()
    path = root / "contributions/extension-listings/command.blitcp.json"
    path.write_text(json.dumps({"extensionId": "command.blitcp", "activation": "default-on"}))
    with pytest.raises(BuilderError):
        exporter.export_directory(root)


def test_source_identity_mismatch_is_rejected(tmp_path: Path) -> None:
    root = copy_sources(tmp_path)
    source = root / "contributions/extensions/command.blitcp.json"
    source.rename(source.with_name("command.wrong-name.json"))
    with pytest.raises(ValueError):
        exporter.export_directory(root)


def test_public_directory_matches_cross_repository_contract(tmp_path: Path) -> None:
    from jsonschema import Draft202012Validator

    root = copy_sources(tmp_path)
    schema = json.loads((REPOSITORY / "contracts/extensions/directory.v1.schema.json").read_text())
    Draft202012Validator(schema).validate(exporter.export_directory(root))
    catalog = exporter.export_directory(root)
    entry = dict(catalog["entries"][0])
    entry.pop("operations", None)
    Draft202012Validator(schema).validate({"schemaVersion": catalog["schemaVersion"], "entries": [entry]})
    v2_schema = json.loads((REPOSITORY / "contracts/extensions/directory.v2.schema.json").read_text())
    Draft202012Validator(v2_schema).validate(exporter.export_directory_v2(root))


def test_v2_listing_metadata_has_separate_credit_and_claim_authority(tmp_path: Path) -> None:
    from jsonschema import Draft202012Validator

    v2_schema = json.loads((REPOSITORY / "contracts/extensions/directory.v2.schema.json").read_text())
    root = copy_sources(tmp_path)
    listing_path = root / "contributions/extension-listings/command.blitcp.json"
    listing_path.write_text(
        json.dumps(
            {
                "schemaVersion": "guard.extension-listing.v2",
                "extensionId": "command.blitcp",
                "tagline": "Reviewed file-transfer operation coverage for blitcp.",
                "summary": "Reviews destructive file-transfer operations through a bounded native command contract.",
                "category": "other",
                "limitations": ["Coverage is limited to reviewed operations and the surrounding Guard policy."],
                "contributors": [{"githubId": "123", "githubLogin": "example-author", "roles": ["author"]}],
                "originalContributions": [
                    {"kind": "pull-request", "url": "https://github.com/hashgraph-online/hol-guard/pull/3020"}
                ],
                "upstream": {"name": "Blitcp", "url": "https://github.com/example/blitcp"},
            }
        )
    )
    row = next(item for item in exporter.export_directory_v2(root)["entries"] if item["id"] == "command.blitcp")
    assert row["contributors"] == [{"githubId": "123", "githubLogin": "example-author", "roles": ["author"]}]
    assert row["maintainerGithubIds"] == []
    profile = {
        "description": "Writes bounded file-transfer coverage.",
        "website": "https://example.com/blitcp",
        "linkedin": "https://www.linkedin.com/in/example-author",
    }
    listing_path.write_text(
        json.dumps(
            {
                **json.loads(listing_path.read_text()),
                "contributors": [
                    {
                        "githubId": "123",
                        "githubLogin": "example-author",
                        "roles": ["author"],
                        "profile": profile,
                    }
                ],
            }
        )
    )
    profiled = next(item for item in exporter.export_directory_v2(root)["entries"] if item["id"] == "command.blitcp")
    assert profiled["contributors"][0]["profile"] == profile
    assert profiled["maintainerGithubIds"] == []
    Draft202012Validator(v2_schema).validate(exporter.export_directory_v2(root))
    assert row["listing"]["path"] == "contributions/extension-listings/command.blitcp.json"


def test_v3_icon_is_projected_into_both_directory_versions(tmp_path: Path) -> None:
    from jsonschema import Draft202012Validator

    root = copy_sources(tmp_path)
    listing_path = root / "contributions/extension-listings/command.blitcp.json"
    listing = {
        "schemaVersion": "guard.extension-listing.v3",
        "extensionId": "command.blitcp",
        "tagline": "Reviewed file-transfer operation coverage for blitcp.",
        "summary": "Reviews destructive file-transfer operations through a bounded native command contract.",
        "category": "delivery-remote",
        "limitations": ["Coverage is limited to reviewed operations and the surrounding Guard policy."],
        "icon": {"url": "https://example.com/blitcp-icon.svg", "alt": "Blitcp icon"},
        "contributors": [],
        "originalContributions": [],
        "upstream": None,
    }
    listing_path.parent.mkdir(parents=True, exist_ok=True)
    listing_path.write_text(json.dumps(listing))
    v1 = exporter.export_directory(root)
    v2 = exporter.export_directory_v2(root)
    assert next(item for item in v1["entries"] if item["id"] == "command.blitcp")["icon"] == listing["icon"]
    assert next(item for item in v2["entries"] if item["id"] == "command.blitcp")["icon"] == listing["icon"]
    v1_schema = json.loads((REPOSITORY / "contracts/extensions/directory.v1.schema.json").read_text())
    v2_schema = json.loads((REPOSITORY / "contracts/extensions/directory.v2.schema.json").read_text())
    Draft202012Validator(v1_schema).validate(v1)
    Draft202012Validator(v2_schema).validate(v2)


def test_v2_directory_supplies_a_valid_summary_for_a_short_legacy_description(tmp_path: Path) -> None:
    root = copy_sources(tmp_path)
    contribution = root / "contributions/extensions/command.blitcp.json"
    payload = json.loads(contribution.read_text())
    payload["description"] = "Short description"
    contribution.write_text(json.dumps(payload))
    row = next(item for item in exporter.export_directory_v2(root)["entries"] if item["id"] == "command.blitcp")
    assert row["summary"] == "Reviewed Guard coverage for command.blitcp."


def test_claim_readiness_report_matches_claim_policy_invariants(tmp_path: Path) -> None:
    root = copy_sources(tmp_path)
    report = exporter.claim_readiness(root)
    assert report["schemaVersion"] == "guard.extension-claim-readiness.v1"
    rows = report["entries"]
    assert len(rows) == len(exporter.export_directory(root)["entries"])
    provenance = [row for row in rows if row["claimPolicy"] == "provenance"]
    assert provenance, "expected at least one provenance entry in the canonical directory"
    for row in provenance:
        expected_eligible = row["acceptedGithubIdCount"] > 0
        assert row["invitationEligible"] is expected_eligible
        assert row["reason"] == ("eligible" if expected_eligible else "empty_accepted_set")
    for row in rows:
        if row["claimPolicy"] != "provenance":
            assert row["invitationEligible"] is False
            assert row["reason"] == "project_policy"


def test_valid_contribution_with_empty_accepted_set_is_not_invitation_eligible(tmp_path: Path) -> None:
    root = copy_sources(tmp_path)
    listing_path = root / "contributions/extension-listings/command.blitcp.json"
    listing_path.write_text(
        json.dumps(
            {
                "schemaVersion": "guard.extension-listing.v1",
                "extensionId": "command.blitcp",
                "tagline": "Reviewed file-transfer operation coverage for blitcp.",
                "category": "other",
                "limitations": ["Coverage is limited to the reviewed operations and the surrounding Guard policy."],
            }
        )
    )
    report = exporter.claim_readiness(root)
    row = next(item for item in report["entries"] if item["id"] == "command.blitcp")
    assert row["claimPolicy"] == "provenance"
    assert row["acceptedGithubIdCount"] == 0
    assert row["invitationEligible"] is False
    assert row["reason"] == "empty_accepted_set"


def test_directory_fixture_preserves_projected_authority_and_exporter_rejects_pending_sources(tmp_path: Path) -> None:
    root = copy_sources(tmp_path)
    pending = root / "contributions/mcp-servers/mcp.pending-fixture.json"
    payload = json.loads((root / "contributions/mcp-servers/mcp.filesystem.json").read_text())
    payload["id"] = "mcp.pending-fixture"
    pending.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match="absent from the canonical native registry"):
        exporter.export_directory(root)
    projected = tmp_path / "projected"
    copy_projected_contribution_sources(root, projected)
    entries = exporter.export_directory(projected)["entries"]
    assert {row["runtimeExtensionId"] for row in entries} == {row.extension_id for row in exporter.native_extensions()}
    assert "mcp.pending-fixture" not in {row["id"] for row in entries}
    known = "contributions/mcp-servers/mcp.filesystem.json"
    assert (projected / known).read_bytes() == (root / known).read_bytes()
