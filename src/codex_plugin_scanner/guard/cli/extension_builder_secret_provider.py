"""Generate a safe, default-off secret-provider manifest skeleton.

The output is intentionally declarative and synthetic. A provider maintainer
replaces the example host, paths and public metadata before running the native
secret-provider conformance command. No credential or network request is read
by this generator.
"""

from __future__ import annotations

import argparse
import json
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
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    _write_new(output, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return {"generated": True, "secret_provider": True, "provider_id": manifest["id"], "output": str(output)}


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
