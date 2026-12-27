#!/usr/bin/env python3
"""Issue a bounded Agent Clusters alpha assertion on the release signing host."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from verify_agent_network_release import eligible

_MANIFEST_PATH = "codex_plugin_scanner/_native/runtime-manifest.json"
ARTIFACT_MANIFEST_PATHS = {
    "native-wheel": _MANIFEST_PATH,
    "desktop-core": f"hol-guard/_internal/{_MANIFEST_PATH}",
}
_MAX_MANIFEST_BYTES = 16 * 1024


def base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def require_alpha(version: str, build_sha: str) -> None:
    if not eligible(version, build_sha):
        raise ValueError("a canonical alpha version and build SHA are required")


def verify_artifact(
    args: argparse.Namespace, *, artifact_family: str | None = None, release_target: str | None = None
) -> None:
    require_alpha(args.version, args.build_sha)
    digest = hashlib.sha256()
    with args.artifact.open("rb") as artifact:
        for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
            digest.update(chunk)
        if digest.hexdigest() != args.verified_sha256:
            raise ValueError("the artifact differs from the verified digest")
        try:
            with ZipFile(artifact) as package:
                manifests = [
                    member for member in package.infolist() if member.filename in ARTIFACT_MANIFEST_PATHS.values()
                ]
                if len(manifests) != 1 or manifests[0].file_size > _MAX_MANIFEST_BYTES:
                    raise ValueError("the artifact must have exactly one bounded native runtime manifest")
                if artifact_family is not None and manifests[0].filename != ARTIFACT_MANIFEST_PATHS.get(
                    artifact_family
                ):
                    raise ValueError("the runtime manifest does not match the approved artifact family")
                with package.open(manifests[0]) as manifest_file:
                    manifest = json.loads(manifest_file.read(_MAX_MANIFEST_BYTES))
        except (BadZipFile, UnicodeError, json.JSONDecodeError):
            raise ValueError("the artifact must be a valid native wheel or Core archive") from None
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema") != "hol-guard-native-runtime.v1"
        or manifest.get("package_version") != args.version
        or manifest.get("source_sha") != args.build_sha
    ):
        raise ValueError("the artifact manifest does not match the asserted alpha version and build")
    if release_target is not None and manifest.get("target") != release_target:
        raise ValueError("the runtime manifest does not match the approved release target")


def sign_verified_release(args: argparse.Namespace, now: datetime, private_key: Ed25519PrivateKey) -> dict[str, str]:
    """Sign for an artifact that was checked against trusted release inventory."""
    require_alpha(args.version, args.build_sha)
    if not re.fullmatch(r"[0-9a-f]{64}", args.verified_sha256):
        raise ValueError("the verified artifact digest must be 64 lowercase hex characters")
    device_bound = args.device_proof_thumbprint is not None
    binding_field = "device_proof_thumbprint" if device_bound else "runtime_public_key"
    binding = args.device_proof_thumbprint if device_bound else args.runtime_public_key
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", binding):
        raise ValueError(f"{binding_field} must be unpadded base64url")
    binding_bytes = base64.urlsafe_b64decode(binding + "=")
    if len(binding_bytes) != 32 or base64url(binding_bytes) != binding:
        raise ValueError(f"{binding_field} must encode exactly 32 bytes")
    for value in (args.signing_key_id, args.revocation_reference):
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", value):
            raise ValueError("key and revocation references must have 1 to 128 identifier characters")
    if not 1 <= args.valid_hours <= 24:
        raise ValueError("validity must be between 1 and 24 hours")

    assertion = {
        "schema_version": "network-alpha-capability/v2" if device_bound else "network-alpha-capability/v1",
        "build_identity": args.build_sha,
        "package_version": args.version,
        "release_channel": "alpha",
        "artifact_reference": f"sha256:{args.verified_sha256}",
        binding_field: binding,
        "protocol_version": "hol-agent-network/1",
        "issued_at": now.isoformat(timespec="seconds"),
        "expires_at": (now + timedelta(hours=args.valid_hours)).isoformat(timespec="seconds"),
        "revocation_reference": args.revocation_reference,
        "signing_key_id": args.signing_key_id,
    }
    canonical = json.dumps(assertion, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**assertion, "signature": base64url(private_key.sign(canonical))}


def load_signing_key(path: Path) -> Ed25519PrivateKey:
    try:
        private_key = load_pem_private_key(path.read_bytes(), password=None)
    except (TypeError, ValueError):
        raise ValueError("the signing key must be an Ed25519 PEM on the release signing host") from None
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("the signing key must be Ed25519")
    return private_key


def issue(args: argparse.Namespace, now: datetime) -> dict[str, str]:
    verify_artifact(args)
    return sign_verified_release(args, now, load_signing_key(args.signing_key))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--verified-sha256", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--build-sha", required=True)
    binding = parser.add_mutually_exclusive_group(required=True)
    binding.add_argument("--runtime-public-key")
    binding.add_argument("--device-proof-thumbprint")
    parser.add_argument("--signing-key", required=True, type=Path)
    parser.add_argument("--signing-key-id", required=True)
    parser.add_argument("--revocation-reference", required=True)
    parser.add_argument("--valid-hours", type=int, default=24)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.output.resolve() in {args.signing_key.resolve(), args.artifact.resolve()}:
            raise ValueError("the output path must be separate from both input files")
        assertion = issue(args, datetime.now(timezone.utc))
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as target:
                temporary = Path(target.name)
                target.write((json.dumps(assertion, sort_keys=True) + "\n").encode("utf-8"))
                target.flush()
                os.fsync(target.fileno())
            os.replace(temporary, args.output)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
