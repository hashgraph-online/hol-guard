"""Optional publisher metadata cannot alter native kits or runtime authority."""

from __future__ import annotations

import io
import json
import socket
from dataclasses import replace
from pathlib import Path
from typing import Literal

import pytest
from jsonschema import Draft202012Validator
from tests.extension_builder_support import REPOSITORY, cli_document, make_kit, metadata

from codex_plugin_scanner.guard.extension_builder.discover import discover
from codex_plugin_scanner.guard.extension_builder.errors import BuilderError
from codex_plugin_scanner.guard.extension_builder.io import canonical_json, checked_path, parse_json, read_bytes
from codex_plugin_scanner.guard.extension_builder.kit import build_kit, load_kit, write_kit
from codex_plugin_scanner.guard.extension_builder.listing import (
    CATEGORY_LABELS,
    LISTING_SCHEMA_V1,
    LISTING_SCHEMA_V3,
    MAX_LISTING_BYTES,
    MAX_TAGLINE_LENGTH,
    category_for_extension,
    listing_schema,
    listing_template,
    validate_listing,
)
from codex_plugin_scanner.guard.extension_builder.listing_cli import main
from codex_plugin_scanner.guard.extension_builder.review import default_review


def load_listing(path: Path, *, expected_id: str) -> dict[str, object]:
    path = checked_path(path)
    if path.name != f"{expected_id}.json":
        raise BuilderError("listing_identity", "Listing filename must match the native contribution ID.")
    return validate_listing(parse_json(read_bytes(path, limit=MAX_LISTING_BYTES)), expected_id=expected_id)


def listing() -> dict[str, object]:
    return json.loads(listing_template(metadata()))


def test_listing_contracts_are_packaged_byte_for_byte() -> None:
    for version in ("v1", "v2", "v3"):
        source = REPOSITORY / f"contracts/extensions/listing.{version}.schema.json"
        packaged = REPOSITORY / f"src/codex_plugin_scanner/guard/extension_builder/listing.{version}.schema.json"
        native = REPOSITORY / f"rust/crates/guard-command/src/listing_schemas/{version}.json"
        canonical = source.read_bytes()
        assert packaged.read_bytes() == canonical  # Older prebuilt compilers and source-checkout callers.
        assert native.read_bytes() == canonical  # Fingerprinted separately in the native compiler build.
    Draft202012Validator(listing_schema()).validate(listing())
    source_schema = json.loads((REPOSITORY / "contracts/extensions/listing.v2.schema.json").read_text())
    assert source_schema["properties"]["tagline"]["maxLength"] == MAX_TAGLINE_LENGTH


def test_v1_listing_remains_readable_while_v3_is_the_new_template() -> None:
    v1 = {
        "schemaVersion": LISTING_SCHEMA_V1,
        "extensionId": "command.builder-demo",
        "tagline": "Reviewed command coverage for Builder Demo.",
        "category": "other",
        "limitations": ["Coverage is limited to the reviewed operations and surrounding Guard policy."],
    }
    assert validate_listing(v1) == v1
    assert listing()["schemaVersion"] == LISTING_SCHEMA_V3


def test_v3_requires_a_public_icon_with_alt_text() -> None:
    row = listing()
    row.pop("icon")
    with pytest.raises(BuilderError):
        validate_listing(row)
    row = listing()
    row["icon"] = {"url": "https://example.com/icon.svg", "alt": "   "}
    with pytest.raises(BuilderError):
        validate_listing(row)


@pytest.mark.parametrize("kind", ["cli", "mcp"])
def test_template_has_no_inferred_claim_or_runtime_authority(kind: Literal["cli", "mcp"]) -> None:
    row = json.loads(listing_template(metadata(kind)))
    assert validate_listing(row, expected_id=row["extensionId"]) == row
    assert "maintainerGithubIds" not in row
    assert "activation" not in row
    assert "trustClass" not in row
    assert row["limitations"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("activation", "default-on"),
        ("schemaVersion", ["guard.extension-listing.v2"]),
        ("trustClass", "first-party"),
        ("detector", "evil.py"),
        ("policy", {}),
        ("email", "private@example.test"),
        ("script", "alert(1)"),
        ("tagline", "short"),
        ("tagline", "x" * 141),
        ("tagline", "  untrimmed line  "),
        ("tagline", "a newline\nis invalid"),
        ("tagline", "a forbidden\x7f character"),
        ("limitations", []),
        ("limitations", ["short"]),
        ("limitations", ["x" * 401]),
        ("limitations", ["a long limitation"] * 2),
        ("category", "certified-safe"),
        ("extensionId", "../../escape"),
        ("extensionId", "command.UPPER"),
        ("maintainerGithubIds", [123]),
        ("maintainerGithubIds", ["0"]),
        ("maintainerGithubIds", ["01"]),
        ("maintainerGithubIds", ["123", "123"]),
        ("maintainerGithubIds", ["9" * 21]),
        ("tags", ["Some Tag"]),
        ("tags", ["valid", "valid"]),
    ],
)
def test_rejects_invalid_or_authoritative_metadata(field: str, value: object) -> None:
    row = listing()
    row[field] = value
    with pytest.raises(BuilderError):
        validate_listing(row)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.test",
        "javascript:alert(1)",
        "https://user:secret@example.test",
        "https://localhost/path",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://169.254.169.254/latest",
        "https://8.8.8.8/",
        "https://example.internal/",
        "https://example.test:8443/",
        "https://example.test\\@attacker.test/",
        "https://example.test/\nsecret",
        "https://intranet/",
    ],
)
def test_rejects_private_or_unsafe_links(url: str) -> None:
    row = listing()
    row["documentationUrl"] = url
    with pytest.raises(BuilderError):
        validate_listing(row)


def test_numeric_maintainers_and_exact_identity() -> None:
    row = listing()
    row["maintainerGithubIds"] = ["123", "99999999999999999999"]
    assert validate_listing(row)["maintainerGithubIds"] == row["maintainerGithubIds"]
    with pytest.raises(BuilderError):
        validate_listing(row, expected_id="command.someone-else")


def test_v2_contributor_profile_is_public_presentation_only() -> None:
    row = listing()
    profile = {
        "description": "Writes bounded file-transfer coverage.",
        "organization": "Example Labs",
        "website": "https://example.com/tools",
        "linkedin": "https://www.linkedin.com/in/example-author",
        "x": "https://x.com/example",
    }
    row["contributors"] = [
        {"githubId": "123", "githubLogin": "example-author", "roles": ["author"], "profile": profile}
    ]
    assert validate_listing(row)["contributors"] == row["contributors"]
    assert "maintainerGithubIds" not in validate_listing(row)
    row["contributors"] = [{"githubId": "123", "githubLogin": "example-author", "roles": ["author"], "profile": {}}]
    with pytest.raises(BuilderError):
        validate_listing(row)
    row["contributors"] = [
        {
            "githubId": "123",
            "githubLogin": "example-author",
            "roles": ["author"],
            "profile": {"website": "https://user:secret@example.com"},
        }
    ]
    with pytest.raises(BuilderError):
        validate_listing(row)
    row["contributors"] = [
        {
            "githubId": "123",
            "githubLogin": "example-author",
            "roles": ["author"],
            "profile": {"linkedin": "https://evil.example/in/example-author"},
        }
    ]
    with pytest.raises(BuilderError):
        validate_listing(row)
    row["contributors"] = [
        {
            "githubId": "123",
            "githubLogin": "example-author",
            "roles": ["author"],
            "profile": {"description": "line one\nline two here"},
        }
    ]
    with pytest.raises(BuilderError):
        validate_listing(row)


def test_several_profiles_stay_inside_the_listing_budget(tmp_path: Path) -> None:
    row = listing()
    profile = {
        "description": "Writes bounded file-transfer coverage.",
        "organization": "Example Labs",
        "website": "https://example.com/tools",
        "linkedin": "https://www.linkedin.com/in/example-author",
        "x": "https://x.com/example",
    }
    row["contributors"] = [
        {
            "githubId": str(1000 + index),
            "githubLogin": f"author-{index}",
            "roles": ["author"],
            "profile": profile,
        }
        for index in range(8)
    ]
    assert validate_listing(row)["contributors"] == row["contributors"]
    extension_id = str(row["extensionId"])
    path = tmp_path / f"{extension_id}.json"
    path.write_text(canonical_json(row), encoding="utf-8")
    assert load_listing(path, expected_id=extension_id)["contributors"] == row["contributors"]
    long_site = "https://example.com/" + ("a" * (1024 - len("https://example.com/")))
    row["summary"] = "S" * 2048
    row["documentationUrl"] = long_site
    row["originalContributions"] = [{"kind": "pull-request", "url": f"{long_site[:-1]}{index}"} for index in range(8)]
    row["contributors"] = [
        {**contributor, "profile": {**profile, "website": long_site}} for contributor in row["contributors"]
    ]
    with pytest.raises(BuilderError, match="byte budget"):
        validate_listing(row)


def test_v2_credit_is_not_accepted_claim_authority() -> None:
    row = listing()
    row.update(
        {
            "contributors": [{"githubId": "123", "githubLogin": "example-author", "roles": ["author"]}],
            "originalContributions": [
                {"kind": "pull-request", "url": "https://github.com/hashgraph-online/hol-guard/pull/3020"}
            ],
            "upstream": {"name": "Builder Demo", "url": "https://github.com/example/builder-demo"},
        }
    )
    parsed = validate_listing(row)
    assert parsed["contributors"] == row["contributors"]
    assert "maintainerGithubIds" not in parsed
    row["contributors"] = [
        {"githubId": "123", "githubLogin": "example-author", "roles": ["author"]},
        {"githubId": "123", "githubLogin": "another-login", "roles": ["co-author"]},
    ]
    with pytest.raises(BuilderError):
        validate_listing(row)


@pytest.mark.parametrize("name", [" Builder Demo", "Builder\nDemo"])
def test_v2_upstream_name_is_plain_text(name: str) -> None:
    row = listing()
    row["upstream"] = {"name": name, "url": "https://github.com/example/builder-demo"}
    with pytest.raises(BuilderError):
        validate_listing(row)


def test_rejects_duplicate_keys_filename_mismatch_and_byte_limit(tmp_path: Path) -> None:
    path = tmp_path / "command.builder-demo.json"
    path.write_text('{"schemaVersion":"guard.extension-listing.v1","schemaVersion":"other"}')
    with pytest.raises(BuilderError):
        load_listing(path, expected_id="command.builder-demo")
    path.write_text(json.dumps(listing()))
    with pytest.raises(BuilderError):
        load_listing(path, expected_id="command.other")
    path.write_text(" " * 16_385)
    with pytest.raises(BuilderError):
        load_listing(path, expected_id="command.builder-demo")


def test_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text(json.dumps(listing()))
    path = tmp_path / "command.builder-demo.json"
    try:
        path.symlink_to(target)
    except OSError:
        pytest.skip("This host does not permit unprivileged symlink creation")
    with pytest.raises(BuilderError):
        load_listing(path, expected_id="command.builder-demo")


@pytest.mark.parametrize("homepage", ["https://intranet/", "https://127.0.0.1/", "https://example.internal/"])
def test_optional_listing_does_not_invalidate_native_metadata(tmp_path: Path, homepage: str) -> None:
    source = tmp_path / "source.json"
    source.write_text(canonical_json(cli_document()), encoding="utf-8")
    discovery = discover("cli", source, replace(metadata(), homepage=homepage))
    kit = build_kit(discovery, default_review(discovery))
    write_kit(kit, tmp_path / "kit")
    assert load_kit(tmp_path / "kit").files == kit.files
    row = json.loads(listing_template(discovery.metadata))
    assert "documentationUrl" not in row
    assert validate_listing(row)["extensionId"] == discovery.metadata.contribution_id


@pytest.mark.parametrize("kind", ["cli", "mcp"])
def test_listing_command_is_explicit_and_never_modifies_a_kit(tmp_path: Path, kind: Literal["cli", "mcp"]) -> None:
    kit = make_kit(tmp_path, kind)
    target = tmp_path / "kit"
    write_kit(kit, target)
    before = {p.relative_to(target): p.read_bytes() for p in target.rglob("*") if p.is_file()}
    output = io.StringIO()
    assert main([str(target)], output=output) == 0
    assert validate_listing(json.loads(output.getvalue()))["extensionId"] == kit.discovery.metadata.contribution_id
    assert {p.relative_to(target): p.read_bytes() for p in target.rglob("*") if p.is_file()} == before
    assert "listing-template.json" not in dict(kit.files)


def test_listing_command_rejects_an_invalid_kit_without_output(tmp_path: Path) -> None:
    output = io.StringIO()
    assert main([str(tmp_path / "missing")], output=output) != 0
    assert output.getvalue() == ""


def test_browser_web_category_is_a_v2_listing_category() -> None:
    row = {**listing(), "category": "browser-web"}
    assert validate_listing(row)["category"] == "browser-web"
    assert CATEGORY_LABELS["browser-web"] == "Browser and web automation"
    v1 = {
        "schemaVersion": LISTING_SCHEMA_V1,
        "extensionId": "command.builder-demo",
        "tagline": "Reviewed command coverage for Builder Demo.",
        "category": "browser-web",
        "limitations": ["Coverage is limited to the reviewed operations and surrounding Guard policy."],
    }
    with pytest.raises(BuilderError):
        validate_listing(v1)


@pytest.mark.parametrize(
    ("extension_id", "expected"),
    [
        ("command.git", "core-safety"),
        ("command.api-gateway", "cloud-infrastructure"),
        ("command.cloud.aws", "cloud-infrastructure"),
        ("command.database.postgresql", "data-resilience"),
        ("command.github", "delivery-remote"),
        ("command.remote.essh", "delivery-remote"),
        ("command.email", "managed-services"),
        ("command.messaging.fixture", "managed-services"),
        ("command.package.node", "package-supply-chain"),
        ("command.tui-runner", "specialized-tools"),
        ("mcp.filesystem", "specialized-tools"),
        ("command.git.extra", "other"),
        ("command.cloud", "other"),
        ("Command.Git", "other"),
        ("command.unknown", "other"),
    ],
)
def test_shared_listing_categories_preserve_exact_and_prefix_rules(extension_id: str, expected: str) -> None:
    assert category_for_extension(extension_id) == expected
    assert CATEGORY_LABELS[expected]


def test_validation_does_not_access_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Listing validation must not access the network")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    assert validate_listing(listing())["extensionId"] == "command.builder-demo"
