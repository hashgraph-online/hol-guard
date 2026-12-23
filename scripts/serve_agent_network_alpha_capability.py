#!/usr/bin/env python3
"""Private Clusters signer. Run behind HTTPS with a release-approved inventory."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from issue_agent_network_alpha_capability import (
    ARTIFACT_MANIFEST_PATHS,
    load_signing_key,
    sign_verified_release,
    verify_artifact,
)
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from verify_agent_network_release import eligible

_REQUEST_FIELDS = {"package_version", "build_identity", "artifact_family", "device_proof_thumbprint"}
_RELEASE_FIELDS = (_REQUEST_FIELDS - {"device_proof_thumbprint"}) | {
    "artifact",
    "verified_sha256",
    "revocation_reference",
}
_RELEASE_TARGET = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_TARGET_FIELD = {"release_target"}


def release_inventory(path: Path) -> dict[tuple[str, str, str, str | None], dict[str, str]]:
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list) or not records:
        raise ValueError("signer needs at least one approved release")

    inventory = {}
    for record in records:
        if (
            not isinstance(record, dict)
            or record.keys() - _TARGET_FIELD != _RELEASE_FIELDS
            or not all(isinstance(value, str) for value in record.values())
        ):
            raise ValueError("invalid release inventory record")
        version, build, family = (record[key] for key in ("package_version", "build_identity", "artifact_family"))
        target = record.get("release_target")
        if target is not None and not _RELEASE_TARGET.fullmatch(target):
            raise ValueError("invalid alpha release target")
        key = (version, build, family, target)
        if family not in ARTIFACT_MANIFEST_PATHS or not eligible(version, build) or key in inventory:
            raise ValueError("invalid or duplicate alpha release identity")
        artifact = Path(record["artifact"])
        if not artifact.is_absolute():
            raise ValueError("release artifact must be an absolute path on the signing host")
        verify_artifact(
            argparse.Namespace(
                version=version,
                build_sha=build,
                artifact=artifact,
                verified_sha256=record["verified_sha256"],
            ),
            artifact_family=family,
            release_target=target,
        )
        inventory[key] = record
    return inventory


def create_app() -> Starlette:
    inventory = release_inventory(Path(os.environ["GUARD_CLUSTERS_SIGNER_INVENTORY"]))
    private_key = load_signing_key(Path(os.environ["GUARD_CLUSTERS_SIGNER_KEY_FILE"]))
    key_id = os.environ["GUARD_CLUSTERS_SIGNER_KEY_ID"]
    portal_token = os.environ["GUARD_CLUSTERS_ISSUER_TOKEN"]
    if len(portal_token) < 32 or not portal_token.isascii() or not portal_token.isalnum():
        raise ValueError("signer requires a high-entropy alphanumeric Portal credential")
    authorization = f"Bearer {portal_token}".encode()

    def respond(value: dict[str, str], status: int = 200) -> JSONResponse:
        return JSONResponse(value, status_code=status, headers={"Cache-Control": "no-store"})

    async def issue(request: Request) -> JSONResponse:
        provided = request.headers.getlist("authorization")
        if len(provided) != 1 or not hmac.compare_digest(provided[0].encode(), authorization):
            return respond({"error": "portal_authorization_required"}, 401)

        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1024:
                    return respond({"error": "invalid_release_request"}, 413)
                raw.extend(chunk)
            payload = json.loads(raw)
        except (UnicodeError, json.JSONDecodeError, ClientDisconnect):
            return respond({"error": "invalid_release_request"}, 400)
        if (
            not isinstance(payload, dict)
            or payload.keys() - _TARGET_FIELD != _REQUEST_FIELDS
            or not all(isinstance(value, str) for value in payload.values())
        ):
            return respond({"error": "invalid_release_request"}, 400)

        version, build, family = (payload[key] for key in ("package_version", "build_identity", "artifact_family"))
        target = payload.get("release_target")
        if target is not None and not _RELEASE_TARGET.fullmatch(target):
            return respond({"error": "invalid_release_request"}, 400)
        # A targetless request can select only a deliberately targetless record.
        selected = inventory.get((version, build, family, target))
        if selected is None:
            return respond({"error": "release_not_approved"}, 404)
        args = argparse.Namespace(
            version=version,
            build_sha=build,
            verified_sha256=selected["verified_sha256"],
            revocation_reference=selected["revocation_reference"],
            signing_key_id=key_id,
            device_proof_thumbprint=payload["device_proof_thumbprint"],
            valid_hours=1,
        )
        try:
            return respond(sign_verified_release(args, datetime.now(timezone.utc), private_key))
        except ValueError:
            return respond({"error": "invalid_release_request"}, 400)

    return Starlette(routes=[Route("/issue", issue, methods=["POST"])])
