"""Generate a safe, default-off secret-provider manifest skeleton.

The output is intentionally declarative and synthetic. A provider maintainer
replaces the example host, paths and public metadata before running the native
secret-provider conformance command. No credential or network request is read
by this generator.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from ..extension_builder.errors import BuilderError
from .extension_builder_cloud import _write_new
from .extension_builder_provider import _native, _refusal


def _safe_slug(value: str | None, *, field: str) -> str:
    text = (value or "").strip().lower()
    maximum = 43 if field == "provider" else 54
    if (
        not text
        or len(text) > maximum
        or not text[0].isalpha()
        or any(char not in "abcdefghijklmnopqrstuvwxyz0123456789._-" for char in text)
    ):
        raise BuilderError(
            "secret_provider_metadata",
            f"Provide a lowercase {field} slug using letters, numbers, dots, hyphens or underscores.",
        )
    return text


def generate_secret_provider_manifest(args: argparse.Namespace) -> dict[str, object]:
    if args.source_adapter != "secret-provider":
        raise BuilderError("secret_provider_source", "Secret-provider drafts use --from secret-provider.")
    if args.input is not None:
        raise BuilderError("secret_provider_input", "Secret-provider drafts use metadata flags instead of --input.")
    slug = _safe_slug(args.slug, field="provider")
    publisher = _safe_slug(args.publisher, field="publisher")
    display_name = args.name or f"{slug} Secret Provider"
    publisher_name = args.publisher_name or publisher
    if len(display_name) > 120 or len(publisher_name) > 120:
        raise BuilderError("secret_provider_metadata", "The provider display name is too long.")
    manifest = {
        "schema": "guard.secret-provider.v1",
        "id": f"provider.{slug}",
        "publisher": {"id": f"publisher.{publisher}", "display_name": publisher_name},
        "display_name": display_name,
        "status": "external",
        "default_enabled": False,
        "connection": {"auth": ["api_token"], "credential_scope": f"provider.{slug}.connection"},
        "endpoints": [
            {
                "scheme": "https",
                "host": "provider.example.test",
                "port": 443,
                "paths": ["/v1/example/record"],
                "redirects": False,
            }
        ],
        "capabilities": ["secret.metadata", "secret.resolve"],
        "references": {
            "scope_pattern": "^[a-z0-9][a-z0-9._-]{0,62}$",
            "name_pattern": "^[a-z0-9][a-z0-9._-]{0,62}$",
            "fields": ["value"],
            "versions": ["latest", "pinned"],
        },
        "limits": {"request_bytes": 8192, "response_bytes": 1048576, "json_depth": 8, "timeout_ms": 3000, "retries": 1},
        "delivery": ["environment", "stdin"],
        "responses": {
            "metadata_pointer": "/data/metadata",
            "value_pointer": "/data/value",
            "version_pointer": "/data/version",
        },
        "privacy": {
            "shares": ["provider_id", "capability", "reference_digest", "outcome"],
            "shares_secret_values": False,
            "shares_connection_credentials": False,
        },
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    artifact_dir = getattr(args, "artifact_dir", None)
    if artifact_dir is None:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        _write_new(output, manifest_text)
        return {"generated": True, "secret_provider": True, "provider_id": manifest["id"], "output": str(output)}

    root = Path(artifact_dir)
    slug_file = slug.translate(str.maketrans({"_": "_u", ".": "_d", "-": "_h"}))
    manifest_path = root / "contributions" / "secret-providers" / f"provider.{slug}.json"
    trust_path = root / "contracts" / "secret-providers" / f"provider.{slug}.trust.v1.json"
    fixture_path = root / "tests" / "fixtures" / "secret-providers" / f"provider.{slug}.v1.json"
    docs_path = root / "docs" / "guard" / "secret-providers" / f"provider.{slug}.md"
    test_path = root / "tests" / f"test_secret_provider_{slug_file}_conformance.py"
    fixture_text = _fixture_text(manifest)
    trust = {
        "schema": "guard.secret-provider-trust.v1",
        "provider_id": _manifest_string(manifest, "id"),
        "publisher_id": _publisher_id(manifest),
        "manifest_digest": _digest(json.dumps(manifest, sort_keys=True, separators=(",", ":"))),
        "schema_version": _manifest_string(manifest, "schema"),
        "adapter_version": "secret-provider-template-v1",
        "status": _manifest_string(manifest, "status"),
        "default_enabled": False,
        "local_enablement_required": True,
        "supported_capabilities": _manifest_capabilities(manifest),
        "supported_platforms": ["macos", "linux", "windows"],
        "conformance_digest": _digest(fixture_text),
    }
    docs_text = _docs_text(manifest)
    test_text = _test_text(manifest_path.relative_to(root), fixture_path.relative_to(root))
    artifacts = {
        manifest_path: manifest_text,
        trust_path: json.dumps(trust, indent=2, sort_keys=True) + "\n",
        fixture_path: fixture_text,
        docs_path: docs_text,
        test_path: test_text,
    }
    _write_artifacts(root, artifacts)
    return {
        "generated": True,
        "secret_provider": True,
        "provider_id": manifest["id"],
        "output": str(manifest_path),
        "artifact_dir": str(root),
        "artifacts": [str(path) for path in artifacts],
    }


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _manifest_string(manifest: Mapping[str, object], key: str) -> str:
    value = manifest.get(key)
    return value if isinstance(value, str) else ""


def _publisher_id(manifest: Mapping[str, object]) -> str:
    publisher = manifest.get("publisher")
    return _manifest_string(publisher, "id") if isinstance(publisher, Mapping) else ""


def _manifest_capabilities(manifest: Mapping[str, object]) -> list[str]:
    capabilities = manifest.get("capabilities")
    return [item for item in capabilities if isinstance(item, str)] if isinstance(capabilities, list) else []


def _fixture_text(manifest: Mapping[str, object]) -> str:
    provider_id = _manifest_string(manifest, "id")
    path = "/v1/example/record"
    endpoints = manifest.get("endpoints")
    if isinstance(endpoints, list) and endpoints and isinstance(endpoints[0], Mapping):
        paths = endpoints[0].get("paths")
        if isinstance(paths, list) and paths and isinstance(paths[0], str):
            path = paths[0]
    fixture = {
        "provider_id": provider_id,
        "host": "provider.example.test",
        "reference": f"guard-secret://{provider_id}/example/token#value?version=1",
        "request": {"method": "GET", "path": path, "query": "version=1"},
        "response": {
            "status": 200,
            "body": {
                "data": {
                    "metadata": {},
                    "value": "fixture-value-7",
                    "version": "1",
                }
            },
        },
        "expected": {"state": "available", "version": "1", "secret_debug": "REDACTED"},
        "privacy": {"value_in_outward_response": False, "value_in_journal": False},
    }
    return json.dumps(fixture, indent=2, sort_keys=True) + "\n"


def _docs_text(manifest: Mapping[str, object]) -> str:
    provider_id = _manifest_string(manifest, "id")
    display_name = _manifest_string(manifest, "display_name")
    return f"""# {display_name} provider contribution

This generated contribution is a synthetic starting point for `{provider_id}`. Replace the example
endpoint and response pointers with the provider's reviewed public contract before submission.

The provider remains disabled by default and requires local administrator enablement. Connection
credentials are write-only native-store inputs. Secret values never enter agent messages, tool
results, receipts, telemetry or contribution artifacts.

Run the generated fixture and `hol-guard extensions validate --secret-provider` before opening a
pull request. Add public setup, privacy, lease, rotation, revocation and disconnect details.
"""


def _test_text(manifest_path: Path, fixture_path: Path) -> str:
    template = '''"""Synthetic conformance tests for a generated provider."""

import json
import re
from pathlib import Path

from codex_plugin_scanner.guard.cli.extension_builder_secret_provider import validate_secret_provider_manifest

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "__MANIFEST_PATH__"
FIXTURE = ROOT / "__FIXTURE_PATH__"


def follow_pointer(value, pointer):
    assert pointer.startswith("/")
    for part in pointer.split("/")[1:]:
        assert re.search(r"~(?![01])", part) is None
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            assert key.isascii() and key.isdecimal() and (key == "0" or not key.startswith("0"))
            value = value[int(key)]
        else:
            value = value[key]
    return value


def test_generated_secret_provider_is_default_off_and_value_free() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert manifest["default_enabled"] is False
    assert manifest["privacy"]["shares_secret_values"] is False
    assert manifest["privacy"]["shares_connection_credentials"] is False
    assert fixture["privacy"]["value_in_outward_response"] is False
    assert fixture["privacy"]["value_in_journal"] is False


def test_generated_secret_provider_fixture_matches_manifest() -> None:
    result = validate_secret_provider_manifest(MANIFEST)
    assert result["passed"] is True, result["problems"]
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert fixture["provider_id"] == manifest["id"]
    assert any(
        endpoint["host"] == fixture["host"] and fixture["request"]["path"] in endpoint["paths"]
        for endpoint in manifest["endpoints"]
    )
    assert fixture["response"]["status"] == 200
    body = fixture["response"]["body"]
    pointers = manifest["responses"]
    assert isinstance(follow_pointer(body, pointers["metadata_pointer"]), dict)
    assert isinstance(follow_pointer(body, pointers["value_pointer"]), str)
    assert follow_pointer(body, pointers["version_pointer"]) == fixture["expected"]["version"]
'''
    return template.replace('"__MANIFEST_PATH__"', repr(manifest_path.as_posix())).replace(
        '"__FIXTURE_PATH__"',
        repr(fixture_path.as_posix()),
    )


def _write_artifacts(root: Path, artifacts: dict[Path, str]) -> None:
    resolved_root = root.resolve()
    created: list[Path] = []
    try:
        for path in artifacts:
            if not path.parent.resolve().is_relative_to(resolved_root):
                raise BuilderError(
                    "output_outside_root",
                    "A generated provider artifact would leave its artifact directory.",
                )
            if path.exists() or path.is_symlink():
                raise BuilderError(
                    "output_exists",
                    "A generated provider artifact already exists; choose a new artifact directory.",
                )
        for path, text in artifacts.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            _write_new(path, text)
            created.append(path)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise


def validate_secret_provider_manifest(manifest: Path) -> dict[str, object]:
    reply = _native(
        "secret-provider-conformance",
        {"manifest": str(manifest.expanduser().absolute())},
        code="secret_provider_validate",
    )
    if reply.get("ok") is not True:
        error = reply.get("error")
        reason = error if isinstance(error, str) else _refusal(reply)
        raise BuilderError("secret_provider_validate", f"The manifest could not be checked: {reason}.")
    problems = reply.get("problems")
    return {
        "validated": True,
        "provider": True,
        "secret_provider": True,
        "provider_id": reply.get("provider_id"),
        "passed": reply.get("passed") is True,
        "problems": problems if isinstance(problems, list) else [],
    }
