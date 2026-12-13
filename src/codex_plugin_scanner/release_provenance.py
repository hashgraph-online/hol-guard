"""Explicit verification of a downloaded release artifact with GitHub CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Protocol, cast

_MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
_MAX_BUNDLE_BYTES = 4 * 1024 * 1024
_COPY_CHUNK_BYTES = 1024 * 1024
_VERIFICATION_TIMEOUT = 45
_MIN_GITHUB_CLI_VERSION = (2, 102, 0)
_REPOSITORY_IDS = "[.[].verificationResult.signature.certificate.sourceRepositoryIdentifier]"


class _ReleaseArguments(Protocol):
    artifact: str
    bundle: str
    format: str
    repository: str
    repository_id: str
    source_ref: str
    source_revision: str
    workflow: str


def _snapshot(source: str, target: Path, limit: int) -> str:
    path = Path(source)
    if not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise ValueError("invalid input size or type")
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as original, target.open("xb") as copy:
        while chunk := original.read(_COPY_CHUNK_BYTES):
            total += len(chunk)
            if total > limit:
                raise ValueError("input exceeded its size limit")
            digest.update(chunk)
            _ = copy.write(chunk)
    if not total:
        raise ValueError("input is empty")
    return digest.hexdigest()


def _validate_expectations(args: _ReleaseArguments, parser: argparse.ArgumentParser) -> None:
    expectations = (
        ("repository", args.repository, r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}"),
        ("repository-id", args.repository_id, r"[1-9][0-9]{0,19}"),
        ("source-revision", args.source_revision, r"[a-fA-F0-9]{40}"),
        ("workflow", args.workflow, r"\.github/workflows/[A-Za-z0-9_.-]{1,100}\.ya?ml"),
    )
    for flag, value, pattern in expectations:
        if not re.fullmatch(pattern, value):
            parser.error(f"verify-release requires a valid --{flag}")
    if not _valid_tag_ref(args.source_ref):
        parser.error("verify-release requires a valid --source-ref")


def _valid_tag_ref(ref: str) -> bool:
    # https://git-scm.com/docs/git-check-ref-format
    return (
        ref.startswith("refs/tags/")
        and not ref.endswith(".")
        and ".." not in ref
        and "@{" not in ref
        and not re.search(r"[\x00-\x20\x7f~^:?*\[\\]", ref)
        and all(
            component and not component.startswith(".") and not component.endswith(".lock")
            for component in ref.split("/")
        )
    )


def _verify(args: _ReleaseArguments, gh: str, artifact: Path, bundle: Path) -> tuple[str, str]:
    try:
        version = subprocess.run(
            [gh, "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        match = re.match(rb"gh version (\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:\+[\w.-]+)?(?=\s|$)", version.stdout)
        if version.returncode or match is None or tuple(map(int, match.groups())) < _MIN_GITHUB_CLI_VERSION:
            return "unavailable", "github_cli_version_unsupported"
        completed = subprocess.run(
            [
                gh,
                "attestation",
                "verify",
                str(artifact),
                "--hostname",
                "github.com",
                "--bundle",
                str(bundle),
                "--repo",
                args.repository,
                "--source-digest",
                args.source_revision.lower(),
                "--source-ref",
                args.source_ref,
                "--signer-workflow",
                f"{args.repository}/{args.workflow}",
                "--format",
                "json",
                "--jq",
                _REPOSITORY_IDS,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=_VERIFICATION_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable", "verifier_unavailable"
    if completed.returncode:
        return "unverified", "provenance_not_verified"
    try:
        repository_ids = cast(object, json.loads(completed.stdout))
    except (UnicodeError, ValueError):
        return "unavailable", "invalid_verifier_response"
    if not isinstance(repository_ids, list) or args.repository_id not in repository_ids:
        return "unverified", "repository_id_not_verified"
    return "verified", "expected_build_verified"


def run_verify_release(namespace: object, parser: argparse.ArgumentParser) -> int:
    args = cast(_ReleaseArguments, namespace)
    _validate_expectations(args, parser)
    digest = None
    bundle_digest = None
    gh = shutil.which("gh")
    if gh is None:
        status, reason = "unavailable", "github_cli_missing"
    else:
        try:
            with TemporaryDirectory(prefix="plugin-scanner-release-") as directory:
                artifact = Path(directory, "artifact")
                bundle = Path(directory, "bundle.jsonl")
                digest = _snapshot(args.artifact, artifact, _MAX_ARTIFACT_BYTES)
                bundle_digest = _snapshot(args.bundle, bundle, _MAX_BUNDLE_BYTES)
                status, reason = _verify(args, gh, artifact, bundle)
        except (OSError, ValueError):
            status, reason = "unavailable", "release_input_unreadable"
    if args.format == "json":
        print(
            json.dumps(
                {
                    "schemaVersion": "github-release-provenance.v1",
                    "status": status,
                    "reason": reason,
                    "artifactSha256": digest,
                    "bundleSha256": bundle_digest,
                    "expected": {
                        "repository": args.repository,
                        "repositoryId": args.repository_id,
                        "sourceRevision": args.source_revision.lower(),
                        "sourceRef": args.source_ref,
                        "signerWorkflow": args.workflow,
                    },
                }
            )
        )
    else:
        print(f"Release provenance {status} ({reason})")
    return 0 if status == "verified" else 1
